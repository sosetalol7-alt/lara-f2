//
//  SptmLab.swift — read-only SPTM UAT baseline reader for the lara research fork.
//  Drop into lara/classes/SptmLab.swift (project uses Xcode 16 synchronized groups,
//  so no pbxproj edit is needed). Callable from lara's bridging header (krw_bridge.h).
//
//  Target: iPhone16,2 (A17 Pro), iOS 27.0.1 (24A446).
//  Only reads via ds_kread64; no writes, no triggers.
//
import SwiftUI
import Foundation
import Combine
import Darwin
import Metal
import UIKit

// Verified from the 24A446 sptm payload (see research/FINDINGS.md).
private let SP_H_TTBAT_LOCK: UInt64  = 0x60                 // byte lock
private let SP_H_SLOT_PTR: UInt64    = 0x78                 // ptr -> 16-byte slots
private let SP_H_ENABLED: UInt64     = 0x80                 // enabled byte
private let SP_H_COUNTERS: UInt64    = 0x82                 // byte counters (2 per ctx)
private let SP_H_SHARED_PTR: UInt64  = 0x138                // ptr -> shared state_object
private let SP_H_VERIFY_FLAG: UInt64 = 0x1a0                // byte flag checked at 0xaca90
private let SP_H_VERIFY_SHIFT: UInt64 = 0x1a1               // shift used at 0xae394/0xacdc0 (live: 0x2a = 42)

private let SP_ST_CTX_ID: UInt64     = 0x18                 // u16 ctx id
private let SP_ST_TABLE: UInt64      = 0x20                 // 24-byte entries per ctx (65 entries)
private let SP_ST_TABLE_COUNT: Int   = 65
private let SP_ST_IDLE_FLAG: UInt64  = 0x638                // RTK idle: 1 while idle
private let SP_ST_Q640: UInt64       = 0x640                // qword between idle and misc
private let SP_ST_MISC_FLAG: UInt64  = 0x648                // other RTK/SPTM flag
private let SP_STATE_MAGIC: UInt64   = 0x4b1d000000000002  // at state+0 and state+8

// Static (unslid) addresses in the 24A446 kernelcache / SPTM image.
// The SPTM Mach-O's first segment (__TEXT) is based at 0xfffffff027004000
// (file offset 0); 0xfffffff027000000 is only a convenient reference base.
private let SP_KERNEL_DEBUG_HDR_GLOBAL: UInt64 = 0xfffffff007d926b0
private let SP_SPTM_MACHO_BASE: UInt64         = 0xfffffff027004000
private let SP_SPTM_REF_BASE: UInt64           = 0xfffffff027000000
private let SP_SPTM_H_OFF: UInt64              = 0x921b8   // relative to REF_BASE (0x8e1b8 from Mach-O base)

@_silgen_name("proc_listpids")
private func sp_proc_listpids(_ type: UInt32, _ typeInfo: UInt32, _ buffer: UnsafeMutableRawPointer?, _ bufferSize: Int32) -> Int32
@_silgen_name("proc_name")
private func sp_proc_name(_ pid: Int32, _ buffer: UnsafeMutableRawPointer?, _ bufferSize: UInt32) -> Int32

private func spHex(_ v: UInt64) -> String { String(format: "0x%016llx", v) }
private func spPlausible(_ p: UInt64) -> Bool {
    // Observed 24A446 kernel/SPTM heap and image pointers all live in this slice
    // of the kernel VA range. Keep this strict; reading an unmapped address with
    // lara's kread64 faults the kernel physical aperture and panics.
    return p >= 0xfffffff000000000 && p < 0xffffffff00000000
}
private func spPageAligned(_ p: UInt64) -> Bool {
    return spPlausible(p) && (p & 0xfff) == 0
}

private struct SpSample: Equatable {
    let lockByte: UInt64
    let h80: UInt64
    let ctxQ: UInt64
    let idle: UInt64
    let st640: UInt64
    let misc: UInt64
    let tableSig: String
}

private struct SpFastSample: Equatable {
    let lockByte: UInt64
    let h80: UInt64
    let ctxQ: UInt64
    let idle: UInt64
    let st640: UInt64
    let st10: UInt64
    let misc: UInt64
    let e0: UInt64
    let e1: UInt64
    let e2: UInt64
    let e0b: UInt64
}

final class SptmLabModel: ObservableObject {
    @Published var output: String = "Run Exploit in lara first, then press Read baseline."
    @Published var busy: Bool = false
    @Published var canSample: Bool = false

    private var hAddr: UInt64 = 0
    private var stateAddr: UInt64 = 0
    private var probeBgTask: UIBackgroundTaskIdentifier = .invalid

    private func kr(_ a: UInt64) -> UInt64 { ds_kread64(a) }

    func readBaseline() {
        if busy { return }
        busy = true
        canSample = false
        output = "reading..."
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collect()
            let haveAddrs = (self.hAddr != 0 && self.stateAddr != 0)
            DispatchQueue.main.async {
                self.output = text
                self.canSample = haveAddrs
                self.busy = false
            }
        }
    }

    // Read-only transition sampler: polls the shared state and per-ctx table.
    func sampleTransitions() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        busy = true
        output = "sampling (read-only, 10 s)..."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collectTransitions(h: h, st: st, duration: 10.0, intervalMs: 100)
            DispatchQueue.main.async {
                self.output = text
                self.busy = false
            }
        }
    }

    // Read-only tight-loop sampler focused on the last table entry (ctx 64),
    // which showed live payload changes during the first 10 s sample.
    func fastSample() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        busy = true
        output = "fast sampling (read-only, 5 s)..."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collectFast(h: h, st: st, duration: 5.0)
            DispatchQueue.main.async {
                self.output = text
                self.busy = false
            }
        }
    }

    // Long read-only probe for the lock-screen test: with lara Keep Alive enabled,
    // lock the screen right after starting; GPU should idle and RTK msg2 should set
    // state+0x638=1, then unlock wakes it (msg3 clears it).
    func lockProbe() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        // Use a UIKit background-task assertion (about 30 s) instead of audio Keep Alive:
        // stop the silent audio session so it cannot keep media/system power state awake.
        if kaenabled { toggleka() }
        let bg = UIApplication.shared.beginBackgroundTask(withName: "SptmLockProbe") { [weak self] in
            guard let self = self else { return }
            if self.probeBgTask != .invalid {
                UIApplication.shared.endBackgroundTask(self.probeBgTask)
                self.probeBgTask = .invalid
            }
        }
        probeBgTask = bg
        guard bg != .invalid else {
            output = "lock probe aborted: could not start a UIKit background task (bgTask invalid)."
            return
        }
        busy = true
        output = "lock-screen idle probe started (15 s, background task, audio keepalive off) — lock the phone now, wait ~8 s, then unlock."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collectFast(h: h, st: st, duration: 15.0, headerNote: " bgTask=1 keepalive=0")
            DispatchQueue.main.async {
                if self.probeBgTask != .invalid {
                    UIApplication.shared.endBackgroundTask(self.probeBgTask)
                    self.probeBgTask = .invalid
                }
                self.output = text
                self.busy = false
            }
        }
    }

    // Switch-app probe: with Keep Alive audio forcing lara to keep sampling in the
    // background, switch to another GPU-using app (e.g. Camera) and return. Looks for
    // RTK set-ctx/idle transitions (ctxQ / idle / st10) caused by GPU context switches.
    func appSwitchProbe() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        if !kaenabled { toggleka() }
        guard kaenabled else {
            output = "app-switch probe aborted: could not enable Keep Alive audio session (kaenabled=false)."
            return
        }
        busy = true
        output = "app-switch probe started (20 s, keepalive=1) — wait ~1 s, switch to Camera (or another GPU app) for ~4 s, then return to lara and wait for it to finish."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collectFast(h: h, st: st, duration: 20.0, headerNote: " keepalive=1 appSwitch=1")
            DispatchQueue.main.async {
                self.output = text
                self.busy = false
            }
        }
    }

    func vmLedgerDump() {
        if busy { return }
        busy = true
        output = "reading VM ledger globals (read-only)..."
        DispatchQueue.global(qos: .userInitiated).async {
            var s = "=== VM ledger probe (read-only) ===\n"
            let slide = ds_get_kernel_slide()
            s += "kernel_slide=\(spHex(slide))\n"
            let addrs: [(String, UInt64)] = [
                ("vm_pages_phys_base?", 0xfffffff007d501d8),
                ("page_meta_ptr", 0xfffffff007d18010),
                ("page_meta_7d18000", 0xfffffff007d18000),
                ("cf2_71c", 0xfffffff007cf271c),
                ("cf2_724", 0xfffffff007cf2724),
                ("cf2_740", 0xfffffff007cf2740),
                ("cf2_748", 0xfffffff007cf2748),
                ("cf2_750", 0xfffffff007cf2750),
                ("pf_cf2020", 0xfffffff007cf2020),
                ("pf_cf5004", 0xfffffff007cf5004),
                ("pf_cf5020", 0xfffffff007cf5020),
                ("pf_b33d100", 0xfffffff00b33d100),
                ("pf_b33d108", 0xfffffff00b33d108),
                ("pf_d9206c", 0xfffffff007d9206c),
                ("pci_b300000", 0xfffffff00b300000),
                ("pci_b31c004", 0xfffffff00b31c004),
                ("pci_b2e0088", 0xfffffff00b2e0088),
                ("pci_b2e8004", 0xfffffff00b2e8004),
            ]
            var pageArray: UInt64 = 0
            for (name, a) in addrs {
                let v = ds_kread64(a + slide)
                s += String(format: "  %@ @%@ = %@\n", name, spHex(a + slide), spHex(v))
                if name == "page_meta_ptr" { pageArray = v }
            }
            guard spPlausible(pageArray), pageArray != 0 else {
                s += "page_meta_ptr not plausible; skipped vm_page dump\n"
                DispatchQueue.main.async { self.output = s; self.busy = false }
                return
            }
            s += "--- first 4 vm_page entries (stride 0x40) at \(spHex(pageArray)) ---\n"
            for i in 0..<4 {
                let base = pageArray + UInt64(i) * 0x40
                var words: [UInt64] = []
                for j in 0..<8 { words.append(ds_kread64(base + UInt64(j) * 8)) }
                let line = words.enumerated().map { String(format: "+%02x=%@", $0.offset * 8, spHex($0.element)) }.joined(separator: " ")
                s += String(format: "  page[%d] @%@: %@\n", i, spHex(base), line)
            }
            s += "=== end VM ledger probe ===\n"
            DispatchQueue.main.async {
                self.output = s
                self.busy = false
            }
        }
    }

    func dtdeviceProbe() {
        if busy { return }
        busy = true
        output = "checking dtdeviceinfod (read-only)..."
        DispatchQueue.global(qos: .userInitiated).async {
            var s = "=== dtdeviceinfod probe (read-only) ===\n"

            // Unprivileged libproc enumeration.
            var foundPIDs: [Int32] = []
            let need = sp_proc_listpids(1, 0, nil, 0)
            if need > 0 {
                let capacity = Int(need) / MemoryLayout<pid_t>.size + 16
                var pids = [pid_t](repeating: 0, count: capacity)
                let got = pids.withUnsafeMutableBytes { raw -> Int32 in
                    sp_proc_listpids(1, 0, raw.baseAddress, Int32(raw.count))
                }
                if got > 0 {
                    let count = min(Int(got) / MemoryLayout<pid_t>.size, pids.count)
                    for i in 0..<count {
                        let pid = pids[i]
                        if pid <= 1 { continue }
                        var nameBuf = [CChar](repeating: 0, count: 64)
                        let n = nameBuf.withUnsafeMutableBytes { raw -> Int32 in
                            sp_proc_name(pid, raw.baseAddress, UInt32(raw.count))
                        }
                        if n > 0 {
                            let nm = nameBuf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
                            if nm == "dtdeviceinfod" { foundPIDs.append(Int32(pid)) }
                        }
                    }
                }
            }
            s += "libproc_pids_found=\(foundPIDs.count) \(foundPIDs.map { String($0) }.joined(separator: ","))\n"

            let path = "/usr/libexec/dtdeviceinfod"
            let rc = path.withCString { access($0, F_OK) }
            let err = rc == 0 ? 0 : errno
            s += "path=\(path) access=\(rc) errno=\(err)\n"

            s += "krw_ready=\(ds_is_ready() ? 1 : 0)\n"
            if ds_is_ready() {
                let slide = ds_get_kernel_slide()
                let proc = "dtdeviceinfod".withCString { procbyname($0) }
                s += String(format: "offs pid=0x%x proc_ro=0x%x ucred=0x%x label=0x%x sandbox=0x%x\n",
                            off_proc_p_pid, off_proc_p_proc_ro, off_proc_ro_p_ucred,
                            off_ucred_cr_label, off_label_l_perpolicy_sandbox)
                s += "kernel_slide=\(spHex(slide)) procbyname=\(spHex(proc))\n"
                if proc != 0 && spPlausible(proc) {
                    let kpid = ds_kread32(proc + UInt64(off_proc_p_pid))
                    let task = proc_task(proc)
                    let rawRO = ds_kread64(proc + UInt64(off_proc_p_proc_ro))
                    let procRO = lara_profile_preserve_ptr(rawRO)
                    s += "pid=\(kpid) task=\(spHex(task)) proc_ro_raw=\(spHex(rawRO)) proc_ro=\(spHex(procRO))\n"
                    if lara_profile_is_kptr(procRO) {
                        let rawUcred = ds_kread64(procRO + UInt64(off_proc_ro_p_ucred))
                        let ucred = lara_profile_preserve_ptr(rawUcred)
                        s += "ucred_raw=\(spHex(rawUcred)) ucred=\(spHex(ucred))\n"
                        if lara_profile_is_kptr(ucred) {
                            let uid = ds_kread32(ucred + 0x18)
                            let ruid = ds_kread32(ucred + 0x1c)
                            let svuid = ds_kread32(ucred + 0x20)
                            s += "uid@0x18=\(uid) ruid@0x1c=\(ruid) svuid@0x20=\(svuid)\n"
                            let labelOff = UInt64(off_ucred_cr_label)
                            let rawLabel = labelOff != 0 ? ds_kread64(ucred + labelOff) : 0
                            let label = lara_profile_preserve_ptr(rawLabel)
                            s += "label_raw=\(spHex(rawLabel)) label=\(spHex(label))\n"
                            if labelOff != 0 && lara_profile_is_kptr(label) && off_label_l_perpolicy_sandbox != 0 {
                                let rawSandbox = ds_kread64(label + UInt64(off_label_l_perpolicy_sandbox))
                                let sandbox = lara_profile_preserve_ptr(rawSandbox)
                                let sentinel = (rawSandbox == UInt64.max || sandbox == UInt64.max) ? 1 : 0
                                s += "sandbox_raw=\(spHex(rawSandbox)) sandbox=\(spHex(sandbox)) sentinel=\(sentinel)\n"
                            }
                        }
                    }
                } else {
                    s += "dtdeviceinfod process not found in kernel allproc\n"
                }
            } else {
                s += "KRW not ready; press Run Exploit first for kernel-backed check\n"
            }
            s += "=== end dtdeviceinfod probe ===\n"
            DispatchQueue.main.async {
                self.output = s
                self.busy = false
            }
        }
    }

    func ptovDump() {
        if busy { return }
        busy = true
        output = "reading PTOV physical ranges..."
        DispatchQueue.global(qos: .userInitiated).async {
            var s = "=== PTOV physical ranges (Terminus KRW) ===\n"
            let n = Int(ds_ptov_count())
            s += "count=\(n)\n"
            var totalPages: UInt64 = 0
            for i in 0..<max(0, n) {
                var pa: UInt64 = 0
                var va: UInt64 = 0
                var pages: UInt32 = 0
                if ds_ptov_entry(Int32(i), &pa, &va, &pages) == 0 {
                    totalPages += UInt64(pages)
                    s += String(format: "  [%02d] pa=%@ va=%@ pages=%u size=%@\n", i, spHex(pa), spHex(va), pages, spHex(UInt64(pages) << 14))
                }
            }
            s += String(format: "totalPages=%llu totalSize=%@\n", totalPages, spHex(totalPages << 14))
            s += "=== end PTOV dump ===\n"
            DispatchQueue.main.async {
                self.output = s
                self.busy = false
            }
        }
    }

    func ioKitInventory() {
        if busy { return }
        busy = true
        output = "enumerating IOKit services (read-only)..."
        DispatchQueue.global(qos: .userInitiated).async {
            let text = uat_io_service_inventory() ?? "uat_io_service_inventory returned nil"
            DispatchQueue.main.async {
                self.output = text
                self.busy = false
            }
        }
    }

    // Experimental stale-GPU-translation canary:
    // mmap-backed MTLBuffer (bytesNoCopy), long-running compute write, munmap the
    // backing while the command buffer is in flight, allocate fresh pages with a
    // canary, then check whether the GPU wrote into the new pages.
    func gpuStaleTest() {
        if busy { return }
        busy = true
        output = "GPU stale-translation batch test (experimental, 8 attempts + control)..."
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collectGpuStaleBatch(attempts: 8)
            DispatchQueue.main.async {
                self.output = text
                self.busy = false
            }
        }
    }

    private func collectGpuStaleBatch(attempts: Int) -> String {
        var s = ""
        func line(_ t: String) { s += t + "\n" }
        line("=== GPU stale-translation BATCH (experimental) ===")
        let size = 64 * 1024
        let psize = 8 * 1024 * 1024
        let sPattern: UInt32 = 0x11111111
        let canary: UInt32 = 0x5A5A5A5A
        // CPU-only control: does a freed 64 KiB mmap page get reused by our next mmap?
        if let sraw = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0), sraw != MAP_FAILED {
            memset(sraw, 0x11, size)
            let urc = munmap(sraw, size)
            if let praw = mmap(nil, psize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0), praw != MAP_FAILED {
                let words = praw.bindMemory(to: UInt32.self, capacity: psize / 4)
                var reused = 0
                for i in 0..<(psize / 4) { if words[i] == sPattern { reused += 1 } }
                line("control(no Metal): munmapRC=\(urc) reused_0x11111111_words_in_P=\(reused)")
                munmap(praw, psize)
            } else {
                line("control(no Metal): mmap P failed")
            }
        } else {
            line("control(no Metal): mmap S failed")
        }
        guard let dev = MTLCreateSystemDefaultDevice() else { line("MTLCreateSystemDefaultDevice failed"); return s }
        line("device=\(dev.name)")
        let shader = """
        #include <metal_stdlib>
        using namespace metal;
        kernel void write_pattern(device uint32_t *out [[buffer(0)]],
                                  constant uint32_t &seed [[buffer(1)]],
                                  uint gid [[thread_position_in_grid]]) {
            uint32_t v = seed + gid;
            for (uint i = 0; i < 30000; i++) {
                out[gid] = v + i;
            }
        }
        """
        let lib: MTLLibrary
        do { lib = try dev.makeLibrary(source: shader, options: nil) }
        catch { line("makeLibrary failed: \(error)"); return s }
        guard let fn = lib.makeFunction(name: "write_pattern") else { line("function missing"); return s }
        let pipe: MTLComputePipelineState
        do { pipe = try dev.makeComputePipelineState(function: fn) }
        catch { line("pipeline failed: \(error)"); return s }
        guard let q = dev.makeCommandQueue() else { line("makeCommandQueue failed"); return s }
        let delaysUs: [UInt32] = [0, 100, 500, 2000, 0, 100, 500, 2000]
        var staleHits = 0
        var reusedAny = 0
        for attempt in 1...attempts {
            let delayUs = delaysUs[(attempt - 1) % delaysUs.count]
            guard let sraw = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0), sraw != MAP_FAILED else {
                line("attempt \(attempt): mmap S failed"); continue
            }
            memset(sraw, 0x11, size)
            guard let buf = dev.makeBuffer(bytesNoCopy: sraw, length: size, options: .storageModeShared, deallocator: nil) else {
                line("attempt \(attempt): makeBuffer failed"); munmap(sraw, size); continue
            }
            guard let cb = q.makeCommandBuffer(), let enc = cb.makeComputeCommandEncoder() else {
                line("attempt \(attempt): command buffer failed"); munmap(sraw, size); continue
            }
            enc.setComputePipelineState(pipe)
            enc.setBuffer(buf, offset: 0, index: 0)
            var seed: UInt32 = 0x11111111
            enc.setBytes(&seed, length: MemoryLayout<UInt32>.size, index: 1)
            enc.dispatchThreads(MTLSize(width: size / 4, height: 1, depth: 1),
                                threadsPerThreadgroup: MTLSize(width: 256, height: 1, depth: 1))
            enc.endEncoding()
            cb.commit()
            if delayUs > 0 { usleep(delayUs) }
            let unmapRC = munmap(sraw, size)
            guard let praw = mmap(nil, psize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0), praw != MAP_FAILED else {
                line("attempt \(attempt): mmap P failed"); cb.waitUntilCompleted(); continue
            }
            let words = praw.bindMemory(to: UInt32.self, capacity: psize / 4)
            var reused = 0
            for i in 0..<(psize / 4) { if words[i] == sPattern { reused += 1 } }
            if reused > 0 { reusedAny += 1 }
            memset(praw, 0x5A, psize)
            cb.waitUntilCompleted()
            var changed = 0
            for i in 0..<(psize / 4) { if words[i] != canary { changed += 1 } }
            let status = cb.status == .completed ? "completed" : "status=\(cb.status.rawValue)"
            if changed > 0 { staleHits += 1 }
            line("attempt \(attempt): delay=\(delayUs)us unmapRC=\(unmapRC) \(status) reused_words=\(reused) changed_words_in_P=\(changed)")
            munmap(praw, psize)
            usleep(10000)
        }
        line("reusedAttempts=\(reusedAny)/\(attempts) staleHits=\(staleHits)/\(attempts)")
        line("=== end GPU stale batch ===")
        return s
    }

    private func collectGpuStaleTest(attempts: Int) -> String {
        var s = ""
        func line(_ t: String) { s += t + "\n" }
        line("=== GPU stale-translation canary test (experimental) ===")
        guard let dev = MTLCreateSystemDefaultDevice() else {
            line("MTLCreateSystemDefaultDevice failed"); return s
        }
        line("device=\(dev.name)")
        let shader = """
        #include <metal_stdlib>
        using namespace metal;
        kernel void write_pattern(device uint32_t *out [[buffer(0)]],
                                  constant uint32_t &seed [[buffer(1)]],
                                  uint gid [[thread_position_in_grid]]) {
            uint32_t v = seed + gid;
            for (uint i = 0; i < 20000; i++) {
                out[gid] = v + i;
            }
        }
        """
        let lib: MTLLibrary
        do { lib = try dev.makeLibrary(source: shader, options: nil) }
        catch { line("makeLibrary failed: \(error)"); return s }
        guard let fn = lib.makeFunction(name: "write_pattern") else { line("function missing"); return s }
        let pipe: MTLComputePipelineState
        do { pipe = try dev.makeComputePipelineState(function: fn) }
        catch { line("pipeline failed: \(error)"); return s }
        guard let q = dev.makeCommandQueue() else { line("makeCommandQueue failed"); return s }

        let size = 64 * 1024
        let psize = 1024 * 1024
        let canary: UInt32 = 0x5A5A5A5A
        var staleHits = 0
        for attempt in 1...attempts {
            let sraw = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
            guard sraw != MAP_FAILED, let sbase = sraw else {
                line("attempt \(attempt): mmap S failed"); continue
            }
            memset(sbase, 0x11, size)
            guard let buf = dev.makeBuffer(bytesNoCopy: sbase, length: size, options: .storageModeShared, deallocator: nil) else {
                line("attempt \(attempt): makeBuffer(bytesNoCopy) failed"); munmap(sbase, size); continue
            }
            guard let cb = q.makeCommandBuffer(), let enc = cb.makeComputeCommandEncoder() else {
                line("attempt \(attempt): command buffer failed"); munmap(sbase, size); continue
            }
            enc.setComputePipelineState(pipe)
            enc.setBuffer(buf, offset: 0, index: 0)
            var seed: UInt32 = 0x11111111
            enc.setBytes(&seed, length: MemoryLayout<UInt32>.size, index: 1)
            let threads = size / 4
            enc.dispatchThreads(MTLSize(width: threads, height: 1, depth: 1),
                                threadsPerThreadgroup: MTLSize(width: 256, height: 1, depth: 1))
            enc.endEncoding()
            cb.commit()
            usleep(500) // let the GPU get going
            let unmapRC = munmap(sbase, size)
            let praw = mmap(nil, psize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
            if praw == MAP_FAILED || praw == nil {
                line("attempt \(attempt): mmap P failed"); cb.waitUntilCompleted(); continue
            }
            let pbase = praw!
            memset(pbase, 0x5A, psize)
            cb.waitUntilCompleted()
            var changed = 0
            let words = pbase.bindMemory(to: UInt32.self, capacity: psize / 4)
            for i in 0..<(psize / 4) {
                if words[i] != canary { changed += 1 }
            }
            let status = cb.status == .completed ? "completed" : "status=\(cb.status.rawValue)"
            if changed > 0 { staleHits += 1 }
            line("attempt \(attempt): unmapRC=\(unmapRC) \(status) changed_words_in_P=\(changed)")
            munmap(pbase, psize)
            usleep(10000)
        }
        line("staleHits=\(staleHits)/\(attempts)")
        line("=== end GPU stale test ===")
        return s
    }

    // IOKit GPU userclient queue/resource churn (selectors 6/7/8/9 verified from the
    // 24A446 IOGPUFamily table) concurrent with the read-only fast sampler.
    func iokitSample() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        busy = true
        output = "IOKit GPU queue/resource churn + fast sampler..."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            var iokitReport = ""
            let sem = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .userInitiated).async {
                usleep(700_000) // let sampler establish baseline first
                iokitReport = uat_gpu_probe_run(6.0) ?? "uat_gpu_probe_run returned nil"
                sem.signal()
            }
            let text = self.collectFast(h: h, st: st, duration: 9.0, headerNote: " iokit=1")
            sem.wait()
            let full = text + "\n" + iokitReport
            DispatchQueue.main.async {
                self.output = full
                self.busy = false
            }
        }
    }

    // IOKit userclient open/close lifecycle churn concurrent with the fast sampler.
    // Tries to exercise context-GART teardown / EP10-EP11 context-ID paths.
    func iokitLifecycleSample() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        busy = true
        output = "IOKit lifecycle churn + fast sampler..."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            var iokitReport = ""
            let sem = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .userInitiated).async {
                usleep(700_000)
                iokitReport = uat_gpu_lifecycle_probe_run(6.0) ?? "uat_gpu_lifecycle_probe_run returned nil"
                sem.signal()
            }
            let text = self.collectFast(h: h, st: st, duration: 9.0, headerNote: " iokitLifecycle=1")
            sem.wait()
            let full = text + "\n" + iokitReport
            DispatchQueue.main.async {
                self.output = full
                self.busy = false
            }
        }
    }

    // Gentle normal Metal activity (create/destroy queue + buffers, tiny blit, wait)
    // concurrent with the read-only fast sampler. Not a race loop: low iteration count.
    func metalSample() {
        if busy || !canSample || hAddr == 0 || stateAddr == 0 { return }
        busy = true
        output = "metal + fast sampler (read-only KRW)..."
        let h = hAddr
        let st = stateAddr
        DispatchQueue.global(qos: .userInitiated).async {
            var metalReport = ""
            let sem = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .userInitiated).async {
                usleep(700_000) // let the sampler establish its first snapshot
                metalReport = self.runGentleMetal(seconds: 5.0)
                sem.signal()
            }
            let text = self.collectFast(h: h, st: st, duration: 8.0)
            sem.wait()
            let full = text + "\n" + metalReport
            DispatchQueue.main.async {
                self.output = full
                self.busy = false
            }
        }
    }

    private func runGentleMetal(seconds: Double) -> String {
        var report = "=== Metal gentle activity (normal MTLDevice/CommandQueue/buffers, no race loop) ===\n"
        guard let dev = MTLCreateSystemDefaultDevice() else {
            report += "MTLCreateSystemDefaultDevice() failed\n"
            return report
        }
        report += "device=\(dev.name)\n"
        let t0 = DispatchTime.now().uptimeNanoseconds
        var iters = 0
        var completed = 0
        while true {
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
            if elapsed >= seconds || iters >= 8 { break }
            autoreleasepool {
                if let q = dev.makeCommandQueue(),
                   let src = dev.makeBuffer(length: 16384, options: .storageModeShared),
                   let dst = dev.makeBuffer(length: 16384, options: .storageModeShared) {
                    memset(src.contents(), 0x41, 16384)
                    if let cb = q.makeCommandBuffer(),
                       let blit = cb.makeBlitCommandEncoder() {
                        blit.copy(from: src, sourceOffset: 0, to: dst, destinationOffset: 0, size: 16384)
                        blit.endEncoding()
                        cb.commit()
                        cb.waitUntilCompleted()
                        if cb.status == .completed { completed += 1 }
                    }
                }
            }
            iters += 1
            usleep(500_000)
        }
        report += String(format: "iterations=%d completed=%d\n", iters, completed)
        report += "=== end Metal activity ===\n"
        return report
    }

    private func fastSnapshot(h: UInt64, st: UInt64) -> SpFastSample {
        let lockByte = kr(h + SP_H_TTBAT_LOCK) & 0xff
        let h80 = kr(h + SP_H_ENABLED)
        let ctxQ = kr(st + SP_ST_CTX_ID)
        let idle = kr(st + SP_ST_IDLE_FLAG) & 0xff
        let st640 = kr(st + SP_ST_Q640)
        let st10 = kr(st + 0x10)
        let misc = kr(st + SP_ST_MISC_FLAG) & 0xff
        let a = st + SP_ST_TABLE + UInt64(SP_ST_TABLE_COUNT - 1) * 24
        let e0 = kr(a)
        let e1 = kr(a + 8)
        let e2 = kr(a + 16)
        let e0b = kr(a)
        return SpFastSample(lockByte: lockByte, h80: h80, ctxQ: ctxQ, idle: idle,
                            st640: st640, st10: st10, misc: misc, e0: e0, e1: e1, e2: e2, e0b: e0b)
    }

    private func fastLine(_ t: Double, _ n: Int, _ s: SpFastSample) -> String {
        return String(format: "t=+%7.4fs n=%d lock=%02llx h80=%016llx ctxQ=%016llx idle=%02llx st640=%016llx st10=%016llx misc=%02llx e64[0]=%016llx e64[1]=%016llx e64[2]=%016llx e64[0]b=%016llx",
                      t, n, s.lockByte, s.h80, s.ctxQ, s.idle, s.st640, s.st10, s.misc, s.e0, s.e1, s.e2, s.e0b)
    }

    private func fullTableScan(st: UInt64) -> (sig: String, statusSig: String) {
        var sig = ""
        var statusSig = ""
        for i in 0..<SP_ST_TABLE_COUNT {
            let a = st + SP_ST_TABLE + UInt64(i) * 24
            let e0 = kr(a)
            let e1 = kr(a + 8)
            let e2 = kr(a + 16)
            let st32 = e0 & 0xffffffff
            if st32 != 0 {
                statusSig += String(format: "%02d:%08llx ", i, st32)
            }
            if st32 != 0 || e1 != 0 || e2 != 0 {
                sig += String(format: "%02d:%08llx:%012llx:%012llx ", i, st32, e1 & 0xffffffffffff, e2 & 0xffffffffffff)
            }
        }
        if sig.isEmpty { sig = "none" }
        if statusSig.isEmpty { statusSig = "none" }
        return (sig, statusSig)
    }

    private func collectFast(h: UInt64, st: UInt64, duration: Double, headerNote: String = "") -> String {
        var out = ""
        func line(_ t: String) { out += t + "\n" }

        line("=== SPTM Lab FAST sampler (read-only, no writes, no GPU trigger) ===")
        line(String(format: "H=%@ state=%@ duration=%.1fs (tight loop, no sleep)%@", spHex(h), spHex(st), duration, headerNote))
        let t0 = DispatchTime.now().uptimeNanoseconds
        let start = fastSnapshot(h: h, st: st)
        var prev = start
        var iterations = 0
        var transitions = 0
        var printed = 0
        var statusEvents = 0
        let maxPrinted = 160

        var lockSeen: Set<UInt64> = [start.lockByte]
        var h80Seen: Set<UInt64> = [start.h80]
        var ctxSeen: Set<UInt64> = [start.ctxQ]
        var idleSeen: Set<UInt64> = [start.idle]
        var miscSeen: Set<UInt64> = [start.misc]
        var st10Seen: Set<UInt64> = [start.st10]
        var e64StatusSeen: Set<UInt64> = []
        var e64PayloadSeen: Set<String> = []
        var fullSigs: Set<String> = []
        var nonzeroStatusSeen: Set<String> = []

        func noteStatus(_ s: SpFastSample) {
            let stA = s.e0 & 0xffffffff
            let stB = s.e0b & 0xffffffff
            e64StatusSeen.insert(stA)
            e64StatusSeen.insert(stB)
            if stA != 0 || stB != 0 { statusEvents += 1 }
        }
        func notePayload(_ s: SpFastSample) {
            e64PayloadSeen.insert(String(format: "%012llx/%012llx", s.e1 & 0xffffffffffff, s.e2 & 0xffffffffffff))
        }
        noteStatus(start)
        notePayload(start)

        line("")
        line("--- fast transitions (status/ctx/idle/lock/e64 payload) ---")
        line(fastLine(0.0, 0, start))

        var nextFullScan = t0
        var lastFullSig = ""
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            let elapsed = Double(now - t0) / 1_000_000_000.0
            if elapsed >= duration { break }
            iterations += 1
            let cur = fastSnapshot(h: h, st: st)
            lockSeen.insert(cur.lockByte)
            h80Seen.insert(cur.h80)
            ctxSeen.insert(cur.ctxQ)
            idleSeen.insert(cur.idle)
            miscSeen.insert(cur.misc)
            st10Seen.insert(cur.st10)
            noteStatus(cur)
            notePayload(cur)

            if now >= nextFullScan {
                let scan = fullTableScan(st: st)
                fullSigs.insert(scan.sig)
                if scan.statusSig != "none" { nonzeroStatusSeen.insert(scan.statusSig) }
                if scan.sig != lastFullSig {
                    lastFullSig = scan.sig
                    if printed < maxPrinted {
                        let t = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
                        line(String(format: "t=+%7.4fs FULL-TABLE-SCAN status=%@ sig=%@", t, scan.statusSig == "none" ? "none" : scan.statusSig, scan.sig))
                        printed += 1
                    }
                }
                nextFullScan = now + 50_000_000 // 50 ms
            }

            if cur != prev {
                let t = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
                transitions += 1
                if printed < maxPrinted {
                    line(fastLine(t, iterations, cur))
                    printed += 1
                }
                prev = cur
            }
        }

        let total = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
        let last = fastSnapshot(h: h, st: st)
        noteStatus(last)
        notePayload(last)
        line("")
        line("--- summary ---")
        line(String(format: "elapsed=%.3fs iterations=%d transitions=%d statusEvents(e64 nonzero)=%d printedLines=%d", total, iterations, transitions, statusEvents, printed))
        line("lockSeen  = " + lockSeen.sorted().map { String(format: "%02llx", $0) }.joined(separator: ","))
        line("idleSeen  = " + idleSeen.sorted().map { String(format: "%02llx", $0) }.joined(separator: ","))
        line("ctxSeen   = " + ctxSeen.sorted().map { spHex($0) }.joined(separator: ","))
        line("miscSeen  = " + miscSeen.sorted().map { String(format: "%02llx", $0) }.joined(separator: ","))
        line("st10Seen  = " + st10Seen.sorted().map { spHex($0) }.joined(separator: ","))
        line("h80Seen   = " + h80Seen.sorted().map { spHex($0) }.joined(separator: ","))
        line("e64StatusSeen = " + e64StatusSeen.sorted().map { String(format: "%08llx", $0) }.joined(separator: ","))
        line("e64PayloadSeen = " + Array(e64PayloadSeen).sorted().joined(separator: " | "))
        line("fullSigsSeen = " + Array(fullSigs).sorted().joined(separator: " | "))
        line("nonzeroStatusSeen = " + (nonzeroStatusSeen.isEmpty ? "none" : Array(nonzeroStatusSeen).sorted().joined(separator: " | ")))
        line("final: " + fastLine(total, iterations, last))
        line("=== end fast sampler ===")
        return out
    }

    private func snapshot(h: UInt64, st: UInt64) -> SpSample {
        let lockByte = kr(h + SP_H_TTBAT_LOCK) & 0xff
        let h80 = kr(h + SP_H_ENABLED)
        let ctxQ = kr(st + SP_ST_CTX_ID)
        let idle = kr(st + SP_ST_IDLE_FLAG) & 0xff
        let st640 = kr(st + SP_ST_Q640)
        let misc = kr(st + SP_ST_MISC_FLAG) & 0xff
        var sig = ""
        for i in 0..<SP_ST_TABLE_COUNT {
            let a = st + SP_ST_TABLE + UInt64(i) * 24
            let e0 = kr(a)
            let e1 = kr(a + 8)
            let e2 = kr(a + 16)
            if (e0 & 0xffffffff) != 0 || e1 != 0 || e2 != 0 {
                sig += String(format: "%02d:%08llx:%012llx:%012llx ", i, e0 & 0xffffffff, e1 & 0xffffffffffff, e2 & 0xffffffffffff)
            }
        }
        if sig.isEmpty { sig = "none" }
        return SpSample(lockByte: lockByte, h80: h80, ctxQ: ctxQ, idle: idle,
                        st640: st640, misc: misc, tableSig: sig)
    }

    private func sampleLine(_ t: Double, _ s: SpSample) -> String {
        return String(format: "t=+%6.3fs lock=%02llx h80=%016llx ctxQ=%016llx idle=%02llx st640=%016llx misc=%02llx active=[%@]",
                      t, s.lockByte, s.h80, s.ctxQ, s.idle, s.st640, s.misc, s.tableSig)
    }

    private func collectTransitions(h: UInt64, st: UInt64, duration: Double, intervalMs: UInt64) -> String {
        var out = ""
        func line(_ t: String) { out += t + "\n" }

        line("=== SPTM Lab RO sampler (read-only, no writes, no GPU trigger) ===")
        line(String(format: "H=%@ state=%@ duration=%.1fs interval=%llums", spHex(h), spHex(st), duration, intervalMs))
        let t0 = DispatchTime.now().uptimeNanoseconds
        let start = snapshot(h: h, st: st)
        var prev = start
        var transitions = 1
        var samples = 0
        var lockSeen: Set<UInt64> = [start.lockByte]
        var h80Seen: Set<UInt64> = [start.h80]
        var ctxSeen: Set<UInt64> = [start.ctxQ]
        var idleSeen: Set<UInt64> = [start.idle]
        var miscSeen: Set<UInt64> = [start.misc]
        var activeEver: Set<String> = []
        if start.tableSig != "none" { activeEver.insert(start.tableSig) }

        line("")
        line("--- transitions ---")
        line(sampleLine(0.0, start))

        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            let elapsed = Double(now - t0) / 1_000_000_000.0
            if elapsed >= duration { break }
            usleep(UInt32(intervalMs * 1000))
            let cur = snapshot(h: h, st: st)
            samples += 1
            lockSeen.insert(cur.lockByte)
            h80Seen.insert(cur.h80)
            ctxSeen.insert(cur.ctxQ)
            idleSeen.insert(cur.idle)
            miscSeen.insert(cur.misc)
            if cur.tableSig != "none" { activeEver.insert(cur.tableSig) }
            if cur != prev {
                let t = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
                line(sampleLine(t, cur))
                transitions += 1
                prev = cur
            }
        }

        let total = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
        let last = snapshot(h: h, st: st)
        line("")
        line("--- summary ---")
        line(String(format: "elapsed=%.3fs polls=%d transitions=%d", total, samples, transitions))
        line("lockSeen  = " + lockSeen.sorted().map { String(format: "%02llx", $0) }.joined(separator: ","))
        line("h80Seen   = " + h80Seen.sorted().map { spHex($0) }.joined(separator: ","))
        line("ctxSeen   = " + ctxSeen.sorted().map { spHex($0) }.joined(separator: ","))
        line("idleSeen  = " + idleSeen.sorted().map { String(format: "%02llx", $0) }.joined(separator: ","))
        line("miscSeen  = " + miscSeen.sorted().map { String(format: "%02llx", $0) }.joined(separator: ","))
        line("activeEver = " + (activeEver.isEmpty ? "none" : Array(activeEver).sorted().joined(separator: " | ")))
        line("final: " + sampleLine(total, last))
        line("=== end sampler ===")
        return out
    }

    private func collect() -> String {
        var s = ""
        func line(_ t: String) { s += t + "\n" }

        line("=== SPTM Lab baseline (read-only) ===")
        line("ds_is_ready   = \(ds_is_ready())")
        let slide = ds_get_kernel_slide()
        line("kernel_slide  = \(spHex(slide))")
        line("kernel_base   = \(spHex(ds_get_kernel_base()))")
        guard ds_is_ready() else {
            line("kernel R/W not ready — run lara's Run Exploit first.")
            return s
        }

        // --- resolve the SPTM image base / H ---
        // The kernel boot log code reads the SPTM load address from the boot Debug Header:
        //   root = *(SP_KERNEL_DEBUG_HDR_GLOBAL + kernel_slide)
        //   hdr  = *(root + 0x60)
        //   sptm_load = *(hdr + 0x10)
        // (kernelcache 0xfffffff00a7d0f28..0xfffffff00a7d1090)
        line("")
        line("--- SPTM base resolution (Debug Header only; no speculative reads) ---")
        // SAFETY: never probe guessed/static SPTM addresses. On 24A446, reading the
        // unslid fallback 0xfffffff0270921b8 via kread64 faulted the kernel physical
        // aperture and panicked (panic-full 2026-12-30 12:41:51 +0100). Only follow
        // pointers that come from the live Debug Header chain and are range-checked.

        let dbgGlobal = SP_KERNEL_DEBUG_HDR_GLOBAL + slide
        let dbgRoot = kr(dbgGlobal)
        line("dbg.global(\(spHex(dbgGlobal))) = \(spHex(dbgRoot))")
        guard spPlausible(dbgRoot) else {
            line("dbg.root out of expected kernel range; baseline aborted before further reads.")
            return s
        }
        let dbgHdr = kr(dbgRoot + 0x60)
        line("dbg.hdr(*(root+0x60)) = \(spHex(dbgHdr))")
        guard spPlausible(dbgHdr) else {
            line("dbg.hdr out of expected kernel range; baseline aborted before further reads.")
            return s
        }
        let sptmLoad = kr(dbgHdr + 0x10)
        line("dbg.sptm(*(hdr+0x10)) = \(spHex(sptmLoad))")
        let machoDelta = SP_SPTM_MACHO_BASE - SP_SPTM_REF_BASE // 0x4000
        guard spPageAligned(sptmLoad), sptmLoad >= machoDelta else {
            line("sptm_load not a plausible page-aligned SPTM address; baseline aborted before further reads.")
            return s
        }
        // sptm_load is the Mach-O __TEXT load address (0xfffffff027004000 + slide).
        // The disassembly/reference base 0xfffffff027000000 is 0x4000 below that.
        let chosenBase = sptmLoad &- machoDelta
        guard spPageAligned(chosenBase) else {
            line("derived SPTM reference base is not page aligned; baseline aborted.")
            return s
        }
        let h = kr(chosenBase + SP_SPTM_H_OFF)
        guard spPageAligned(h) else {
            line("H pointer \(spHex(h)) is not a plausible page-aligned SPTM pointer; baseline aborted before further reads.")
            return s
        }
        let chosenShared = kr(h + SP_H_SHARED_PTR)
        guard spPlausible(chosenShared) else {
            line("shared state pointer \(spHex(chosenShared)) is out of range; baseline aborted before further reads.")
            return s
        }
        let m0 = kr(chosenShared)
        let m1 = kr(chosenShared + 8)
        guard m0 == SP_STATE_MAGIC && m1 == SP_STATE_MAGIC else {
            line("state magic invalid (\(spHex(m0))/\(spHex(m1))); baseline aborted before further reads.")
            return s
        }
        line("using debug-header-macho: ref_base=\(spHex(chosenBase)) slide_rel_ref=\(spHex(chosenBase &- SP_SPTM_REF_BASE))")
        line("validated H=\(spHex(h)) state=\(spHex(chosenShared)) magic=\(spHex(m0))/\(spHex(m1))")

        line("")
        line("[H] *(\(spHex(chosenBase + SP_SPTM_H_OFF))) = \(spHex(h))")

        line("--- H raw qwords 0x00..0x1b0 ---")
        var off: UInt64 = 0
        while off <= 0x1b0 {
            let v = kr(h + off)
            line("  H+\(String(format: "%03llx", off)) = \(spHex(v))")
            off += 8
        }

        let lockWord   = kr(h + SP_H_TTBAT_LOCK)
        let slotsPtr   = kr(h + SP_H_SLOT_PTR)
        let enabledQ   = kr(h + SP_H_ENABLED)
        let sharedPtr  = chosenShared
        let verifyFlag = kr(h + SP_H_VERIFY_FLAG) & 0xff
        let verifyShift = kr(h + SP_H_VERIFY_SHIFT) & 0xff

        line("")
        line("ttbat_lock(H+0x60)  = \(spHex(lockWord))")
        line("slots_ptr(H+0x78)   = \(spHex(slotsPtr))")
        line("enabled qword(H+0x80) = \(spHex(enabledQ))  bit0=\(enabledQ & 1)")
        line("shared_state(H+0x138) = \(spHex(sharedPtr))")
        line("verify flag(H+0x1a0) = \(spHex(verifyFlag))  shift(H+0x1a1) = \(spHex(verifyShift))")

        // --- slots ---
        if spPageAligned(slotsPtr) {
            line("")
            line("--- slots (16 B each), first 16 ---")
            for i in 0..<16 {
                let a = slotsPtr + UInt64(i) * 16
                let q0 = kr(a), q1 = kr(a + 8)
                line(String(format: "  slot[%02d] @%@  q0=%@ q1=%@", i, spHex(a), spHex(q0), spHex(q1)))
            }
        } else {
            line("slots_ptr not plausible, skipping slots")
        }

        // --- shared state_object ---
        line("")
        line("[state_object] *(H+0x138) = \(spHex(sharedPtr))")
        guard spPlausible(sharedPtr) else {
            line("shared state pointer not plausible; stopping.")
            return s
        }

        line("--- state_object raw qwords 0x00..0x38 ---")
        var so: UInt64 = 0
        while so <= 0x38 {
            line("  ST+\(String(format: "%02llx", so)) = \(spHex(kr(sharedPtr + so)))")
            so += 8
        }
        let idleByte = kr(sharedPtr + SP_ST_IDLE_FLAG)
        let miscByte = kr(sharedPtr + SP_ST_MISC_FLAG)
        let ctxId    = kr(sharedPtr + SP_ST_CTX_ID)
        line("")
        line("state.ctx_id (u16 @+0x18) = 0x\(String(ctxId & 0xffff, radix: 16))  (raw qword \(spHex(ctxId)))")
        line("state.idle   (u8  @+0x638) = \(spHex(idleByte))")
        line("state.misc   (u8  @+0x648) = \(spHex(miscByte))")

        line("")
        line("--- per-ctx entries: state+0x20+24*i (3 qwords) + H counter bytes @0x82+2*i ---")
        for i in 0..<16 {
            let a = sharedPtr + SP_ST_TABLE + UInt64(i) * 24
            let w0 = kr(a), w1 = kr(a + 8), w2 = kr(a + 16)
            let cq = kr(h + SP_H_COUNTERS + UInt64(2 * i))
            line(String(format: "  ctx[%02d] ctr=%02llx/%02llx  e0=%@ e1=%@ e2=%@", i, cq & 0xff, (cq >> 8) & 0xff, spHex(w0), spHex(w1), spHex(w2)))
        }

        line("")
        line("=== end baseline ===")
        // Stash resolved pointers for the read-only sampler (only used after this returns).
        self.hAddr = h
        self.stateAddr = sharedPtr
        return s
    }
}

struct SptmLabView: View {
    @StateObject private var model = SptmLabModel()

    var body: some View {
        NavigationView {
            VStack(spacing: 8) {
                VStack(spacing: 6) {
                    HStack(spacing: 8) {
                        Button {
                            model.readBaseline()
                        } label: {
                            Label("Read baseline", systemImage: "eye")
                                .font(.headline)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy)
                        Button {
                            model.sampleTransitions()
                        } label: {
                            Label("Sample 10s", systemImage: "waveform.path.ecg")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        Button {
                            model.fastSample()
                        } label: {
                            Label("Fast 5s (ctx64)", systemImage: "bolt")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Button {
                            model.metalSample()
                        } label: {
                            Label("Metal + 8s", systemImage: "cpu")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        Button {
                            model.lockProbe()
                        } label: {
                            Label("Lock probe 15s", systemImage: "lock")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Button {
                            model.appSwitchProbe()
                        } label: {
                            Label("App-switch 20s", systemImage: "apps.iphone")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Spacer()
                        Text(model.busy ? "working…" : "read-only")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    HStack(spacing: 8) {
                        Button {
                            model.iokitSample()
                        } label: {
                            Label("IOKit churn 9s", systemImage: "gearshape.2")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Button {
                            model.iokitLifecycleSample()
                        } label: {
                            Label("IOKit lifecycle 9s", systemImage: "arrow.triangle.2.circlepath")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy || !model.canSample)
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        Button {
                            model.gpuStaleTest()
                        } label: {
                            Label("GPU stale test", systemImage: "memorychip")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy)
                        Button {
                            model.ioKitInventory()
                        } label: {
                            Label("IOKit inventory", systemImage: "list.bullet")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy)
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        Button {
                            model.ptovDump()
                        } label: {
                            Label("PTOV dump", systemImage: "map")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy)
                        Button {
                            model.vmLedgerDump()
                        } label: {
                            Label("VM ledger", systemImage: "list.number")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy)
                        Button {
                            model.dtdeviceProbe()
                        } label: {
                            Label("dtdevice probe", systemImage: "person.crop.circle")
                                .font(.headline)
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy)
                        Spacer()
                    }
                }
                .padding(.horizontal)

                ScrollView {
                    Text(model.output)
                        .font(.system(size: 10, weight: .regular, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .background(Color(.secondarySystemBackground))
                .cornerRadius(8)
                .padding(.horizontal)
            }
            .padding(.top, 8)
            .navigationTitle("SPTM Lab")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
    }
}
