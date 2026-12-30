//
//  UatGpuProbe.m — bounded, non-privileged IOKit GPU queue/resource churn probe.
//  Research-only. Uses the public IOGPUDeviceUserClient external method table
//  selectors verified from the 24A446 kernelcache:
//    sel 6  s_new_command_queue   (structIn size = IOGPU+624, structOut size 16)
//    sel 7  s_delete_command_queue (1 scalar input, queue ID)
//    sel 8  s_new_resource        (structIn >= 0x58 / use 0x100, structOut 0x1000)
//    sel 9  s_delete_resource     (1 scalar input, resource ID)
//

#import "UatGpuProbe.h"

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <mach/mach.h>
#import <dlfcn.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>

typedef mach_port_t sp_io_object_t;
typedef sp_io_object_t sp_io_service_t;
typedef sp_io_object_t sp_io_connect_t;

static void *g_sp_iokit = NULL;
static CFMutableDictionaryRef (*sp_IOServiceMatching)(const char *) = NULL;
static sp_io_service_t (*sp_IOServiceGetMatchingService)(mach_port_t, CFDictionaryRef) = NULL;
static kern_return_t (*sp_IOServiceOpen)(sp_io_service_t, task_port_t, uint32_t, sp_io_connect_t *) = NULL;
static kern_return_t (*sp_IOServiceClose)(sp_io_connect_t) = NULL;
static kern_return_t (*sp_IOConnectCallMethod)(sp_io_connect_t, uint32_t,
                                               const uint64_t *, uint32_t,
                                               const void *, size_t,
                                               uint64_t *, uint32_t *,
                                               void *, size_t *) = NULL;
static kern_return_t (*sp_IOObjectRelease)(sp_io_object_t) = NULL;
static kern_return_t (*sp_IOServiceGetMatchingServices)(mach_port_t, CFDictionaryRef, sp_io_object_t *) = NULL;
static sp_io_object_t (*sp_IOIteratorNext)(sp_io_object_t) = NULL;
static kern_return_t (*sp_IORegistryEntryGetName)(sp_io_object_t, char *) = NULL;
static CFTypeRef (*sp_IORegistryEntryCreateCFProperty)(sp_io_object_t, CFStringRef, CFAllocatorRef, uint32_t) = NULL;

static int sp_load_iokit(void) {
    if (g_sp_iokit) return 1;
    g_sp_iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_GLOBAL);
    if (!g_sp_iokit) return 0;
    sp_IOServiceMatching = dlsym(g_sp_iokit, "IOServiceMatching");
    sp_IOServiceGetMatchingService = dlsym(g_sp_iokit, "IOServiceGetMatchingService");
    sp_IOServiceOpen = dlsym(g_sp_iokit, "IOServiceOpen");
    sp_IOServiceClose = dlsym(g_sp_iokit, "IOServiceClose");
    sp_IOConnectCallMethod = dlsym(g_sp_iokit, "IOConnectCallMethod");
    sp_IOObjectRelease = dlsym(g_sp_iokit, "IOObjectRelease");
    sp_IOServiceGetMatchingServices = dlsym(g_sp_iokit, "IOServiceGetMatchingServices");
    sp_IOIteratorNext = dlsym(g_sp_iokit, "IOIteratorNext");
    sp_IORegistryEntryGetName = dlsym(g_sp_iokit, "IORegistryEntryGetName");
    sp_IORegistryEntryCreateCFProperty = dlsym(g_sp_iokit, "IORegistryEntryCreateCFProperty");
    return sp_IOServiceMatching && sp_IOServiceGetMatchingService && sp_IOServiceOpen &&
           sp_IOServiceClose && sp_IOConnectCallMethod && sp_IOObjectRelease;
}

static sp_io_connect_t sp_open_gpu(uint32_t *out_kr, char *out_name, size_t out_name_sz) {
    const char *names[] = {"AGXAccelerator", "IOGPU", "AGXAcceleratorG16P", "IOGPUDevice", NULL};
    sp_io_connect_t conn = MACH_PORT_NULL;
    uint32_t last_kr = 0;
    for (int i = 0; names[i]; i++) {
        CFMutableDictionaryRef match = sp_IOServiceMatching(names[i]);
        if (!match) continue;
        sp_io_service_t svc = sp_IOServiceGetMatchingService(MACH_PORT_NULL, match);
        if (svc == MACH_PORT_NULL) { last_kr = 0xe00002c2u; continue; }
        sp_io_connect_t c = MACH_PORT_NULL;
        kern_return_t kr = sp_IOServiceOpen(svc, mach_task_self(), 1, &c); // clientType 1 = AGXDeviceUserClient
        if (sp_IOObjectRelease) sp_IOObjectRelease(svc);
        if (kr == KERN_SUCCESS && c != MACH_PORT_NULL) {
            strlcpy(out_name, names[i], out_name_sz);
            if (out_kr) *out_kr = 0;
            return c;
        }
        last_kr = (uint32_t)kr;
    }
    if (out_kr) *out_kr = last_kr;
    out_name[0] = '\0';
    return conn;
}

static NSString *sp_run_locked(double seconds) {
    NSMutableString *r = [NSMutableString string];
    [r appendString:@"=== IOKit GPU queue/resource churn (bounded, non-privileged) ===\n"];
    if (!sp_load_iokit()) {
        [r appendString:@"dlopen IOKit failed\n"];
        return r;
    }
    uint32_t open_kr = 0;
    char svc_name[64] = {0};
    sp_io_connect_t conn = sp_open_gpu(&open_kr, svc_name, sizeof(svc_name));
    if (conn == MACH_PORT_NULL) {
        [r appendFormat:@"IOServiceOpen failed (clientType=1): kr=0x%08x\n", open_kr];
        return r;
    }
    [r appendFormat:@"service=%s clientType=1 open_kr=0\n", svc_name];

    uint8_t *qin = calloc(1, 0x1000);
    uint8_t *qout = calloc(1, 0x100);
    uint8_t *rin = calloc(1, 0x100);
    uint8_t *rout = calloc(1, 0x1000);
    if (!qin || !qout || !rin || !rout) {
        [r appendString:@"calloc failed\n"];
        if (qin) free(qin); if (qout) free(qout); if (rin) free(rin); if (rout) free(rout);
        if (sp_IOServiceClose) sp_IOServiceClose(conn);
        return r;
    }

    // --- selector 6/7: find the exact queue input size and test create/delete once ---
    const size_t q_sizes[] = {0x410, 0x408, 0x400, 0x418, 0x420, 0x440, 0x480, 0x500, 0x600, 0x800, 0x1000};
    size_t q_size = 0;
    uint64_t qid = 0;
    uint32_t qcreate_kr = 0;
    for (size_t i = 0; i < sizeof(q_sizes)/sizeof(q_sizes[0]); i++) {
        memset(qin, 0, q_sizes[i]);
        memset(qout, 0, 0x100);
        size_t out_sz = 16; // table requires structureOutputSize == 16
        kern_return_t kr = sp_IOConnectCallMethod(conn, 6, NULL, 0, qin, q_sizes[i],
                                                  NULL, NULL, qout, &out_sz);
        if (kr == KERN_SUCCESS) {
            q_size = q_sizes[i];
            memcpy(&qid, qout, sizeof(qid));
            qcreate_kr = 0;
            break;
        }
        qcreate_kr = (uint32_t)kr;
    }
    if (q_size == 0) {
        [r appendFormat:@"sel6 new_command_queue: no size accepted (last kr=0x%08x)\n", qcreate_kr];
        // still try resource calibration below
    } else {
        uint64_t qin_scalar[1] = {qid};
        kern_return_t dkr = sp_IOConnectCallMethod(conn, 7, qin_scalar, 1, NULL, 0,
                                                   NULL, NULL, NULL, NULL);
        [r appendFormat:@"sel6 new_command_queue: inputSize=0x%zx kr=0 qid=%llu; sel7 delete kr=0x%08x\n",
         q_size, qid, (uint32_t)dkr];
    }

    // --- selector 8/9: resource calibration ---
    memset(rin, 0, 0x100);
    *(uint32_t *)(rin + 0) = 0;        // resType ordinary
    *(uint32_t *)(rin + 20) = 0;       // flags
    *(uint64_t *)(rin + 24) = 0;       // protectionOptions
    *(uint64_t *)(rin + 72) = 0x4000;  // size
    memset(rout, 0, 0x1000);
    size_t rout_sz = 0x1000;
    kern_return_t rkr = sp_IOConnectCallMethod(conn, 8, NULL, 0, rin, 0x100,
                                               NULL, NULL, rout, &rout_sz);
    uint32_t rid = 0;
    uint32_t rdel_kr = 0;
    if (rkr == KERN_SUCCESS) {
        memcpy(&rid, rout + 36, sizeof(rid));
        uint64_t rin_scalar[1] = {rid};
        kern_return_t dkr = sp_IOConnectCallMethod(conn, 9, rin_scalar, 1, NULL, 0,
                                                   NULL, NULL, NULL, NULL);
        rdel_kr = (uint32_t)dkr;
        [r appendFormat:@"sel8 new_resource: kr=0 rid=%u; sel9 delete kr=0x%08x\n", rid, rdel_kr];
    } else {
        [r appendFormat:@"sel8 new_resource: kr=0x%08x\n", (uint32_t)rkr];
    }

    // --- bounded churn: queue create/delete + resource create/delete ---
    unsigned long q_ok = 0, q_fail = 0, r_ok = 0, r_fail = 0;
    uint32_t q_first_err = 0, r_first_err = 0;
    CFTimeInterval t0 = CFAbsoluteTimeGetCurrent();
    CFTimeInterval elapsed = 0;
    while ((elapsed = CFAbsoluteTimeGetCurrent() - t0) < seconds) {
        if (q_size != 0) {
            memset(qin, 0, q_size);
            memset(qout, 0, 0x100);
            size_t out_sz = 16;
            kern_return_t kr = sp_IOConnectCallMethod(conn, 6, NULL, 0, qin, q_size,
                                                      NULL, NULL, qout, &out_sz);
            if (kr == KERN_SUCCESS) {
                uint64_t q = 0;
                memcpy(&q, qout, sizeof(q));
                uint64_t sc[1] = {q};
                kern_return_t dkr = sp_IOConnectCallMethod(conn, 7, sc, 1, NULL, 0,
                                                           NULL, NULL, NULL, NULL);
                if (dkr == KERN_SUCCESS) q_ok++; else { q_fail++; if (!q_first_err) q_first_err = (uint32_t)dkr; }
            } else {
                q_fail++;
                if (!q_first_err) q_first_err = (uint32_t)kr;
            }
        }
        memset(rin, 0, 0x100);
        *(uint32_t *)(rin + 0) = 0;
        *(uint32_t *)(rin + 20) = 0;
        *(uint64_t *)(rin + 24) = 0;
        *(uint64_t *)(rin + 72) = 0x4000;
        memset(rout, 0, 0x1000);
        rout_sz = 0x1000;
        kern_return_t kr = sp_IOConnectCallMethod(conn, 8, NULL, 0, rin, 0x100,
                                                  NULL, NULL, rout, &rout_sz);
        if (kr == KERN_SUCCESS) {
            uint32_t rr = 0;
            memcpy(&rr, rout + 36, sizeof(rr));
            uint64_t sc[1] = {rr};
            kern_return_t dkr = sp_IOConnectCallMethod(conn, 9, sc, 1, NULL, 0,
                                                       NULL, NULL, NULL, NULL);
            if (dkr == KERN_SUCCESS) r_ok++; else { r_fail++; if (!r_first_err) r_first_err = (uint32_t)dkr; }
        } else {
            r_fail++;
            if (!r_first_err) r_first_err = (uint32_t)kr;
        }
        if ((q_ok + r_ok) > 2000000UL) break; // hard cap
    }
    [r appendFormat:@"churn elapsed=%.3fs q_create_delete_ok=%lu q_fail=%lu (first kr=0x%08x) r_create_delete_ok=%lu r_fail=%lu (first kr=0x%08x)\n",
     elapsed, q_ok, q_fail, q_first_err, r_ok, r_fail, r_first_err];
    [r appendString:@"=== end IOKit churn ===\n"];

    free(qin); free(qout); free(rin); free(rout);
    sp_IOServiceClose(conn);
    return r;
}

static NSString *sp_run_lifecycle_locked(double seconds) {
    NSMutableString *r = [NSMutableString string];
    [r appendString:@"=== IOKit GPU userclient lifecycle churn (open -> queue/resource -> close) ===\n"];
    if (!sp_load_iokit()) {
        [r appendString:@"dlopen IOKit failed\n"];
        return r;
    }
    uint8_t *qin = calloc(1, 0x410);
    uint8_t *qout = calloc(1, 0x100);
    uint8_t *rin = calloc(1, 0x100);
    uint8_t *rout = calloc(1, 0x1000);
    if (!qin || !qout || !rin || !rout) {
        [r appendString:@"calloc failed\n"];
        if (qin) free(qin); if (qout) free(qout); if (rin) free(rin); if (rout) free(rout);
        return r;
    }
    unsigned long cycles = 0, open_ok = 0, open_fail = 0;
    unsigned long q_ok = 0, q_fail = 0, r_ok = 0, r_fail = 0;
    uint32_t last_open_err = 0, last_q_err = 0, last_r_err = 0;
    char last_svc[64] = {0};
    CFTimeInterval t0 = CFAbsoluteTimeGetCurrent();
    CFTimeInterval elapsed = 0;
    while ((elapsed = CFAbsoluteTimeGetCurrent() - t0) < seconds) {
        if (cycles >= 200000UL) break;
        cycles++;
        uint32_t okr = 0;
        char nm[64] = {0};
        sp_io_connect_t conn = sp_open_gpu(&okr, nm, sizeof(nm));
        if (conn == MACH_PORT_NULL) {
            open_fail++; last_open_err = okr;
            continue;
        }
        open_ok++;
        if (!last_svc[0]) strlcpy(last_svc, nm, sizeof(last_svc));

        memset(qin, 0, 0x410);
        memset(qout, 0, 0x100);
        size_t qout_sz = 16;
        kern_return_t qkr = sp_IOConnectCallMethod(conn, 6, NULL, 0, qin, 0x410,
                                                   NULL, NULL, qout, &qout_sz);
        if (qkr == KERN_SUCCESS) {
            uint64_t qid = 0;
            memcpy(&qid, qout, sizeof(qid));
            uint64_t sc[1] = {qid};
            kern_return_t dkr = sp_IOConnectCallMethod(conn, 7, sc, 1, NULL, 0,
                                                       NULL, NULL, NULL, NULL);
            if (dkr == KERN_SUCCESS) q_ok++; else { q_fail++; last_q_err = (uint32_t)dkr; }
        } else {
            q_fail++; last_q_err = (uint32_t)qkr;
        }

        memset(rin, 0, 0x100);
        *(uint32_t *)(rin + 0) = 0;
        *(uint32_t *)(rin + 20) = 0;
        *(uint64_t *)(rin + 24) = 0;
        *(uint64_t *)(rin + 72) = 0x4000;
        memset(rout, 0, 0x1000);
        size_t rout_sz = 0x1000;
        kern_return_t rkr = sp_IOConnectCallMethod(conn, 8, NULL, 0, rin, 0x100,
                                                   NULL, NULL, rout, &rout_sz);
        if (rkr == KERN_SUCCESS) {
            uint32_t rid = 0;
            memcpy(&rid, rout + 36, sizeof(rid));
            uint64_t sc[1] = {rid};
            kern_return_t dkr = sp_IOConnectCallMethod(conn, 9, sc, 1, NULL, 0,
                                                       NULL, NULL, NULL, NULL);
            if (dkr == KERN_SUCCESS) r_ok++; else { r_fail++; last_r_err = (uint32_t)dkr; }
        } else {
            r_fail++; last_r_err = (uint32_t)rkr;
        }

        sp_IOServiceClose(conn);
    }
    [r appendFormat:@"cycles=%lu elapsed=%.3fs service=%s open_ok=%lu open_fail=%lu (last open kr=0x%08x)\n",
     cycles, elapsed, last_svc[0] ? last_svc : "none", open_ok, open_fail, last_open_err];
    [r appendFormat:@"queue_ok=%lu queue_fail=%lu (last kr=0x%08x); resource_ok=%lu resource_fail=%lu (last kr=0x%08x)\n",
     q_ok, q_fail, last_q_err, r_ok, r_fail, last_r_err];
    [r appendString:@"=== end IOKit lifecycle churn ===\n"];
    free(qin); free(qout); free(rin); free(rout);
    return r;
}

NSString * _Nullable uat_gpu_lifecycle_probe_run(double seconds) {
    if (seconds <= 0) seconds = 4.0;
    if (seconds > 12.0) seconds = 12.0;
    @autoreleasepool {
        return sp_run_lifecycle_locked(seconds);
    }
}

NSString * _Nullable uat_io_service_inventory(void) {
    @autoreleasepool {
        NSMutableString *r = [NSMutableString string];
        [r appendString:@"=== IOKit registry inventory (read-only) ===\n"];
        if (!sp_load_iokit() || !sp_IOServiceGetMatchingServices || !sp_IOIteratorNext || !sp_IORegistryEntryGetName) {
            [r appendString:@"IOKit symbols unavailable\n"];
            return r;
        }
        const char *classes[] = {
            "AppleSmartIO2", "AppleSmartIO", "ASIOKit",
            "AppleT8110DART", "IODARTMapperNub", "IODARTMapper", "IODART",
            "AppleDCP", "AppleMobileDispH16P-DCP", "IOMobileFramebuffer", "AppleCLCD",
            "IOGPU", "AGXAccelerator", NULL
        };
        for (int ci = 0; classes[ci]; ci++) {
            CFMutableDictionaryRef match = sp_IOServiceMatching(classes[ci]);
            if (!match) continue;
            sp_io_object_t iter = MACH_PORT_NULL;
            kern_return_t kr = sp_IOServiceGetMatchingServices(MACH_PORT_NULL, match, &iter);
            int count = 0;
            [r appendFormat:@"[%s] matching_services_kr=0x%08x count=", classes[ci], (uint32_t)kr];
            if (kr == KERN_SUCCESS && iter != MACH_PORT_NULL) {
                sp_io_object_t svc = MACH_PORT_NULL;
                while ((svc = sp_IOIteratorNext(iter)) != MACH_PORT_NULL) {
                    count++;
                    if (count <= 4) {
                        char name[128] = {0};
                        if (sp_IORegistryEntryGetName) sp_IORegistryEntryGetName(svc, name);
                        [r appendFormat:@"\n  %d: name=%s", count, name[0] ? name : "?"];
                        if (sp_IORegistryEntryCreateCFProperty) {
                            const char *keys[] = {"IOClass", "IOUserClientClass", NULL};
                            for (int ki = 0; keys[ki]; ki++) {
                                CFTypeRef prop = NULL;
                                CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, keys[ki], kCFStringEncodingUTF8);
                                if (key) {
                                    prop = sp_IORegistryEntryCreateCFProperty(svc, key, kCFAllocatorDefault, 0);
                                    CFRelease(key);
                                    if (prop) {
                                        if (CFGetTypeID(prop) == CFStringGetTypeID()) {
                                            char val[160] = {0};
                                            CFStringGetCString((CFStringRef)prop, val, sizeof(val), kCFStringEncodingUTF8);
                                            [r appendFormat:@" %s=%s", keys[ki], val];
                                        }
                                        CFRelease(prop);
                                    }
                                }
                            }
                        }
                    }
                    BOOL tryOpen = (strcmp(classes[ci], "AppleSmartIO2") == 0 ||
                                    strcmp(classes[ci], "AppleSmartIO") == 0 ||
                                    strcmp(classes[ci], "IODARTMapperNub") == 0 ||
                                    strcmp(classes[ci], "IODARTMapper") == 0);
                    if (tryOpen && count <= 2) {
                        uint32_t types[] = {0, 1};
                        for (int ti = 0; ti < 2; ti++) {
                            sp_io_connect_t conn = MACH_PORT_NULL;
                            kern_return_t okr = sp_IOServiceOpen(svc, mach_task_self(), types[ti], &conn);
                            [r appendFormat:@" open(type=%u)=0x%08x", types[ti], (uint32_t)okr];
                            if (okr == KERN_SUCCESS && conn != MACH_PORT_NULL && sp_IOServiceClose) sp_IOServiceClose(conn);
                        }
                    }
                    sp_IOObjectRelease(svc);
                }
                sp_IOObjectRelease(iter);
            }
            [r appendFormat:@"\n  total=%d\n", count];
        }
        [r appendString:@"=== end IOKit inventory ===\n"];
        return r;
    }
}

NSString * _Nullable uat_gpu_probe_run(double seconds) {
    if (seconds <= 0) seconds = 4.0;
    if (seconds > 12.0) seconds = 12.0;
    @autoreleasepool {
        return sp_run_locked(seconds);
    }
}
