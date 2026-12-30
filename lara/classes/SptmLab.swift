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

// Verified from the 24A446 sptm payload (see research/FINDINGS.md).
private let SP_H_TTBAT_LOCK: UInt64  = 0x60                 // byte lock
private let SP_H_SLOT_PTR: UInt64    = 0x78                 // ptr -> 16-byte slots
private let SP_H_ENABLED: UInt64     = 0x80                 // enabled byte
private let SP_H_COUNTERS: UInt64    = 0x82                 // byte counters (2 per ctx)
private let SP_H_SHARED_PTR: UInt64  = 0x138                // ptr -> shared state_object
private let SP_H_VERIFY_FLAG: UInt64 = 0x1a0

private let SP_ST_CTX_ID: UInt64     = 0x18                 // u16 ctx id
private let SP_ST_TABLE: UInt64      = 0x20                 // 24-byte entries per ctx
private let SP_ST_IDLE_FLAG: UInt64  = 0x638                // RTK idle: 1 while idle
private let SP_ST_MISC_FLAG: UInt64  = 0x648                // other RTK/SPTM flag
private let SP_STATE_MAGIC: UInt64   = 0x4b1d000000000002  // at state+0 and state+8

// Static (unslid) addresses in the 24A446 kernelcache / SPTM image.
// The SPTM Mach-O's first segment (__TEXT) is based at 0xfffffff027004000
// (file offset 0); 0xfffffff027000000 is only a convenient reference base.
private let SP_KERNEL_DEBUG_HDR_GLOBAL: UInt64 = 0xfffffff007d926b0
private let SP_SPTM_MACHO_BASE: UInt64         = 0xfffffff027004000
private let SP_SPTM_REF_BASE: UInt64           = 0xfffffff027000000
private let SP_SPTM_H_OFF: UInt64              = 0x921b8   // relative to REF_BASE (0x8e1b8 from Mach-O base)

private func spHex(_ v: UInt64) -> String { String(format: "0x%016llx", v) }
private func spPlausible(_ p: UInt64) -> Bool {
    // kernel/SPTM pointers on this build are 0xfffffff0... or 0xfffffe...
    return p >= 0xffff000000000000
}
private func spPageAligned(_ p: UInt64) -> Bool {
    return p >= 0xffff000000000000 && p < 0xfffffffffffff000 && (p & 0xfff) == 0
}

final class SptmLabModel: ObservableObject {
    @Published var output: String = "Run Exploit in lara first, then press Read baseline."
    @Published var busy: Bool = false

    private func kr(_ a: UInt64) -> UInt64 { ds_kread64(a) }

    func readBaseline() {
        if busy { return }
        busy = true
        output = "reading..."
        DispatchQueue.global(qos: .userInitiated).async {
            let text = self.collect()
            DispatchQueue.main.async {
                self.output = text
                self.busy = false
            }
        }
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
        line("--- SPTM base resolution ---")
        var candidates: [(String, UInt64)] = []

        let dbgGlobal = SP_KERNEL_DEBUG_HDR_GLOBAL + slide
        let dbgRoot = kr(dbgGlobal)
        line("dbg.global(\(spHex(dbgGlobal))) = \(spHex(dbgRoot))")
        if spPlausible(dbgRoot) {
            let dbgHdr = kr(dbgRoot + 0x60)
            line("dbg.hdr(*(root+0x60)) = \(spHex(dbgHdr))")
            if spPlausible(dbgHdr) {
                let sptmLoad = kr(dbgHdr + 0x10)
                line("dbg.sptm(*(hdr+0x10)) = \(spHex(sptmLoad))")
                if spPageAligned(sptmLoad) {
                    // sptm_load is the Mach-O __TEXT load address (0xfffffff027004000 + sptm_slide).
                    // The disassembly/reference base 0xfffffff027000000 is 0x4000 below that.
                    if sptmLoad >= SP_SPTM_MACHO_BASE - SP_SPTM_REF_BASE {
                        let machoRef = sptmLoad &- (SP_SPTM_MACHO_BASE - SP_SPTM_REF_BASE)
                        if spPageAligned(machoRef) {
                            candidates.append(("debug-header-macho", machoRef))
                        }
                    }
                    // Also try sptm_load as-is in case the boot header stores the region base.
                    candidates.append(("debug-header-region", sptmLoad))
                }
            }
        }
        let slideBase = SP_SPTM_REF_BASE + slide
        if spPageAligned(slideBase) {
            candidates.append(("static+kernel_slide", slideBase))
        }
        if spPageAligned(SP_SPTM_REF_BASE) {
            candidates.append(("static-unslid", SP_SPTM_REF_BASE))
        }

        var chosenName = ""
        var chosenBase: UInt64 = 0
        var h: UInt64 = 0
        var chosenShared: UInt64 = 0
        var chosenStateOK = false

        for (name, base) in candidates {
            let hCandidate = kr(base + SP_SPTM_H_OFF)
            var note = "H=\(spHex(hCandidate))"
            if spPlausible(hCandidate) {
                let sh = kr(hCandidate + SP_H_SHARED_PTR)
                let m0 = spPlausible(sh) ? kr(sh) : 0
                let m1 = spPlausible(sh) ? kr(sh + 8) : 0
                let ok = (m0 == SP_STATE_MAGIC && m1 == SP_STATE_MAGIC)
                note += " state=\(spHex(sh)) magic=\(spHex(m0))/\(spHex(m1)) \(ok ? "VALID" : "invalid")"
                if ok && chosenBase == 0 {
                    chosenName = name
                    chosenBase = base
                    h = hCandidate
                    chosenShared = sh
                    chosenStateOK = true
                }
            }
            line("  candidate[\(name)] base=\(spHex(base)) \(note)")
        }

        guard chosenStateOK else {
            line("no SPTM base candidate produced a valid state_object magic; baseline aborted.")
            line("(no further reads performed)")
            return s
        }
        line("using \(chosenName): ref_base=\(spHex(chosenBase)) slide_rel_ref=\(spHex(chosenBase &- SP_SPTM_REF_BASE))")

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
        let verifyQ    = kr(h + SP_H_VERIFY_FLAG)
        let verifyByte = verifyQ & 0xff

        line("")
        line("ttbat_lock(H+0x60)  = \(spHex(lockWord))")
        line("slots_ptr(H+0x78)   = \(spHex(slotsPtr))")
        line("enabled qword(H+0x80) = \(spHex(enabledQ))")
        line("shared_state(H+0x138) = \(spHex(sharedPtr))")
        line("verify(H+0x1a0 qword) = \(spHex(verifyQ))  byte=\(spHex(verifyByte))")

        // --- slots ---
        if spPlausible(slotsPtr) {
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
        return s
    }
}

struct SptmLabView: View {
    @StateObject private var model = SptmLabModel()

    var body: some View {
        NavigationView {
            VStack(spacing: 8) {
                HStack {
                    Button {
                        model.readBaseline()
                    } label: {
                        Label("Read baseline", systemImage: "eye")
                            .font(.headline)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.busy)
                    Spacer()
                    Text(model.busy ? "reading…" : "read-only")
                        .font(.caption)
                        .foregroundColor(.secondary)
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
