#include "haseeb/boot_image.hpp"
#include "haseeb/compression.hpp"
#include "haseeb/cpio_reader.hpp"
#include "haseeb/kernel_boot.hpp"
#include "haseeb/machine.hpp"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace haseeb::vm;

namespace {

std::vector<uint8_t> GzipVec(const std::vector<uint8_t>& v) {
    return CompressionCodec::CompressGzip(v.data(), v.size());
}

std::vector<uint8_t> Lz4FVec(const std::vector<uint8_t>& v) {
    return CompressionCodec::CompressLz4Frame(v.data(), v.size());
}

std::vector<uint8_t> Lz4LVec(const std::vector<uint8_t>& v) {
    return CompressionCodec::CompressLz4Legacy(v.data(), v.size());
}

CpioEntry MakeCpio(const std::string& name, uint32_t mode, std::vector<uint8_t> data = {}) {
    CpioEntry e;
    e.name = name;
    e.mode = mode;
    e.uid = 0;
    e.gid = 0;
    e.nlink = 1;
    e.mtime = 0;
    e.data = std::move(data);
    return e;
}

// --- Minimal AArch64 Assembler Helpers ---
uint32_t Movz(uint8_t xd, uint16_t imm16, uint8_t hw = 0) {
    return 0xD2800000u | (static_cast<uint32_t>(hw & 3u) << 21) |
           (static_cast<uint32_t>(imm16) << 5) | (xd & 31u);
}

uint32_t Movk(uint8_t xd, uint16_t imm16, uint8_t hw) {
    return 0xF2800000u | (static_cast<uint32_t>(hw & 3u) << 21) |
           (static_cast<uint32_t>(imm16) << 5) | (xd & 31u);
}

void EmitImm64(std::vector<uint32_t>& code, uint8_t xd, uint64_t val) {
    code.push_back(Movz(xd, static_cast<uint16_t>(val & 0xFFFFu), 0));
    code.push_back(Movk(xd, static_cast<uint16_t>((val >> 16) & 0xFFFFu), 1));
    code.push_back(Movk(xd, static_cast<uint16_t>((val >> 32) & 0xFFFFu), 2));
    code.push_back(Movk(xd, static_cast<uint16_t>((val >> 48) & 0xFFFFu), 3));
}

uint32_t Adr(uint8_t xd, int32_t byte_offset) {
    uint32_t u21 = static_cast<uint32_t>(byte_offset) & 0x1FFFFFu;
    uint32_t immlo = u21 & 3u;
    uint32_t immhi = (u21 >> 2) & 0x7FFFFu;
    return 0x10000000u | (immlo << 29) | (immhi << 5) | (xd & 31u);
}

uint32_t AddImm64(uint8_t xd, uint8_t xn, uint16_t imm12) {
    return 0x91000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) |
           (static_cast<uint32_t>(xn & 31u) << 5) | (xd & 31u);
}

uint32_t SubImm64(uint8_t xd, uint8_t xn, uint16_t imm12) {
    return 0xD1000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) |
           (static_cast<uint32_t>(xn & 31u) << 5) | (xd & 31u);
}

uint32_t CmpImm64(uint8_t xn, uint16_t imm12) {
    return 0xF100001Fu | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) |
           (static_cast<uint32_t>(xn & 31u) << 5);
}

uint32_t LdrW(uint8_t wt, uint8_t xn, uint16_t imm12_bytes = 0) {
    return 0xB9400000u | (static_cast<uint32_t>((imm12_bytes / 4u) & 0xFFFu) << 10) |
           (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
}

uint32_t Ldrb(uint8_t wt, uint8_t xn, uint16_t imm12_bytes = 0) {
    return 0x39400000u | (static_cast<uint32_t>(imm12_bytes & 0xFFFu) << 10) |
           (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
}

uint32_t Strb(uint8_t wt, uint8_t xn, uint16_t imm12_bytes = 0) {
    return 0x39000000u | (static_cast<uint32_t>(imm12_bytes & 0xFFFu) << 10) |
           (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
}

uint32_t Svc(uint16_t imm = 0) {
    return 0xD4000001u | (static_cast<uint32_t>(imm) << 5);
}

uint32_t Hvc(uint16_t imm = 0) {
    return 0xD4000002u | (static_cast<uint32_t>(imm) << 5);
}

uint32_t B(int32_t rel_insns) {
    return 0x14000000u | (static_cast<uint32_t>(rel_insns) & 0x03FFFFFFu);
}

uint32_t BCond(uint8_t cond, int32_t rel_insns) {
    return 0x54000000u | ((static_cast<uint32_t>(rel_insns) & 0x7FFFFu) << 5) | (cond & 0xFu);
}

uint32_t Cbz64(uint8_t xt, int32_t rel_insns) {
    return 0xB4000000u | ((static_cast<uint32_t>(rel_insns) & 0x7FFFFu) << 5) | (xt & 31u);
}

void AppendLe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

// Wraps raw AArch64 machine instructions (+ appended rodata) into a minimal valid ET_EXEC ELF64
std::vector<uint8_t> BuildMinimalAArch64Elf64(const std::vector<uint8_t>& code_and_data,
                                              uint64_t base_va = 0x0000000000400000ULL) {
    constexpr uint64_t kCodeOffset = 0x100ULL;
    const uint64_t file_size = kCodeOffset + code_and_data.size();
    std::vector<uint8_t> elf(file_size, 0);

    elf[0] = 0x7Fu; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2u;    // ELFCLASS64
    elf[5] = 1u;    // ELFDATA2LSB
    elf[6] = 1u;    // EV_CURRENT
    auto write16 = [&](size_t off, uint16_t v) {
        elf[off] = static_cast<uint8_t>(v & 0xFFu);
        elf[off + 1] = static_cast<uint8_t>(v >> 8);
    };
    auto write32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) elf[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
    };
    auto write64 = [&](size_t off, uint64_t v) {
        for (int i = 0; i < 8; ++i) elf[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
    };

    write16(16, 2u);                    // e_type = ET_EXEC
    write16(18, 183u);                  // e_machine = EM_AARCH64
    write32(20, 1u);                    // e_version
    write64(24, base_va + kCodeOffset); // e_entry
    write64(32, 64ULL);                 // e_phoff
    write16(52, 64u);                   // e_ehsize
    write16(54, 56u);                   // e_phentsize
    write16(56, 1u);                    // e_phnum

    // Single RWX PT_LOAD mapping entire binary
    write32(64 + 0, 1u);                   // PT_LOAD
    write32(64 + 4, 7u);                   // PF_R | PF_W | PF_X
    write64(64 + 8, 0ULL);                 // p_offset
    write64(64 + 16, base_va);             // p_vaddr
    write64(64 + 24, base_va);             // p_paddr
    write64(64 + 32, file_size);           // p_filesz
    write64(64 + 40, file_size + 4096ULL); // p_memsz
    write64(64 + 48, 4096ULL);             // p_align

    std::memcpy(elf.data() + kCodeOffset, code_and_data.data(), code_and_data.size());
    return elf;
}

// Wraps kernel + ramdisk into an Android boot.img v2
std::vector<uint8_t> BuildBootImgV2(const std::vector<uint8_t>& kernel,
                                    const std::vector<uint8_t>& ramdisk,
                                    const std::string& cmdline) {
    constexpr uint32_t kPage = 4096u;
    auto align_up = [&](size_t v) { return (v + kPage - 1u) & ~static_cast<size_t>(kPage - 1u); };
    const size_t k_off = kPage;
    const size_t r_off = k_off + align_up(kernel.size());
    const size_t total = r_off + align_up(ramdisk.size());

    std::vector<uint8_t> img(total, 0u);
    auto put32 = [&](size_t off, uint32_t v) {
        img[off] = v & 0xFFu;
        img[off + 1] = (v >> 8) & 0xFFu;
        img[off + 2] = (v >> 16) & 0xFFu;
        img[off + 3] = (v >> 24) & 0xFFu;
    };
    std::memcpy(img.data(), "ANDROID!", 8);
    put32(8, static_cast<uint32_t>(kernel.size()));
    put32(16, static_cast<uint32_t>(ramdisk.size()));
    put32(36, kPage);
    put32(40, 2u); // header_version = 2
    size_t c_len = std::min<size_t>(cmdline.size(), 511u);
    std::memcpy(img.data() + 64, cmdline.data(), c_len);
    if (!kernel.empty()) std::memcpy(img.data() + k_off, kernel.data(), kernel.size());
    if (!ramdisk.empty()) std::memcpy(img.data() + r_off, ramdisk.data(), ramdisk.size());
    return img;
}

struct CodeBlobBuilder {
    std::vector<uint32_t> insns;
    std::vector<uint8_t> data;
    struct Patch {
        size_t insn_idx;
        uint8_t rd;
        size_t data_offset;
    };
    std::vector<Patch> patches;

    size_t AddString(const std::string& s) {
        size_t off = data.size();
        data.insert(data.end(), s.begin(), s.end());
        data.push_back('\0');
        return off;
    }

    size_t EmitAdrPlaceholder(uint8_t rd, size_t data_offset) {
        size_t idx = insns.size();
        insns.push_back(0);
        patches.push_back({idx, rd, data_offset});
        return idx;
    }

    std::vector<uint8_t> Finalize() {
        const size_t code_bytes = insns.size() * 4u;
        for (const auto& p : patches) {
            int32_t insn_byte_off = static_cast<int32_t>(p.insn_idx * 4u);
            int32_t target_byte_off = static_cast<int32_t>(code_bytes + p.data_offset);
            insns[p.insn_idx] = Adr(p.rd, target_byte_off - insn_byte_off);
        }
        std::vector<uint8_t> blob;
        blob.reserve(code_bytes + data.size());
        for (uint32_t i : insns) AppendLe32(blob, i);
        blob.insert(blob.end(), data.begin(), data.end());
        return blob;
    }
};

// Test 1: Gzip (stored & DEFLATE), LZ4 Frame & LZ4 Legacy roundtrips + BootImageParser inspection
void TestCompressionAndBootInspection() {
    std::vector<uint8_t> sample;
    for (int i = 0; i < 64; ++i) {
        const char line[] = "haseeb-vm-deflate-lz4-test-pattern-0123456789\n";
        sample.insert(sample.end(), line, line + sizeof(line) - 1);
    }

    std::string err;
    std::vector<uint8_t> gz = GzipVec(sample);
    std::vector<uint8_t> gz_out;
    ArchiveFormat fmt = ArchiveFormat::Unknown;
    assert(CompressionCodec::DecompressAuto(gz, gz_out, fmt, err));
    assert(fmt == ArchiveFormat::Gzip);
    assert(gz_out == sample);

    // Corrupt CRC32 must fail cleanly
    std::vector<uint8_t> bad_gz = gz;
    bad_gz[bad_gz.size() - 6] ^= 0xFFu;
    std::vector<uint8_t> bad_out;
    assert(!CompressionCodec::DecompressAuto(bad_gz, bad_out, fmt, err));

    // LZ4 Frame roundtrip
    std::vector<uint8_t> lz4f = Lz4FVec(sample);
    std::vector<uint8_t> lz4f_out;
    assert(CompressionCodec::DecompressAuto(lz4f, lz4f_out, fmt, err));
    assert(fmt == ArchiveFormat::Lz4Frame);
    assert(lz4f_out == sample);

    // LZ4 Legacy roundtrip
    std::vector<uint8_t> lz4l = Lz4LVec(sample);
    std::vector<uint8_t> lz4l_out;
    assert(CompressionCodec::DecompressAuto(lz4l, lz4l_out, fmt, err));
    assert(fmt == ArchiveFormat::Lz4Legacy);
    assert(lz4l_out == sample);

    // Inspect compressed ARM64 kernel + compressed ramdisk inside boot.img
    std::vector<uint8_t> fake_arm64(512, 0u);
    fake_arm64[8] = 0x00u; fake_arm64[9] = 0x00u; fake_arm64[10] = 0x08u; // text_offset=0x80000
    fake_arm64[56] = 'A'; fake_arm64[57] = 'R'; fake_arm64[58] = 'M'; fake_arm64[59] = 0x64u;
    std::vector<uint8_t> k_gz = GzipVec(fake_arm64);

    CpioEntry e1 = MakeCpio("magiskinit", 0100755u, {0x7Fu, 'E', 'L', 'F'});
    CpioEntry e2 = MakeCpio(".backup/.magisk", 0100644u,
                            {'K', 'E', 'E', 'P', 'V', 'E', 'R', 'I', 'T', 'Y', '=', '1'});
    std::vector<uint8_t> rd_lz4 = Lz4FVec(CpioArchive::Build({e1, e2}));

    std::vector<uint8_t> boot = BuildBootImgV2(k_gz, rd_lz4, "androidboot.selinux=permissive");
    ParsedBootImage parsed;
    assert(BootImageParser::ParseBootBytes(boot, parsed, err) == VmError::Ok);
    assert(parsed.kernel_info.compression == KernelCompression::Gzip);
    assert(parsed.magisk_detected);

    assert(BootImageParser::DecompressKernelAndInspect(parsed, err) == VmError::Ok);
    assert(parsed.kernel_info.valid_arm64_magic);
    assert(parsed.kernel_info.text_offset == 0x80000ULL);
    std::cout << "[PASS] Test 1: Gzip/LZ4 codecs + compressed kernel & Magisk ramdisk inspection\n";
}

// Test 2: SVR4 newc CPIO Archive parsing including concatenated archives
void TestCpioArchive() {
    std::vector<CpioEntry> base = {
        MakeCpio("sbin", 0040755u),
        MakeCpio("init", 0100755u, {'I', 'N', 'I', 'T'}),
        MakeCpio("sbin/su", 0120777u, {'/', 'm', 'a', 'g', 'i', 's', 'k', 'i', 'n', 'i', 't'}),
    };
    std::vector<CpioEntry> overlay = {
        MakeCpio(".backup/.magisk", 0100644u, {'M', 'A', 'G', 'I', 'S', 'K'}),
    };
    std::vector<uint8_t> combined = CpioArchive::Build(base);
    std::vector<uint8_t> part2 = CpioArchive::Build(overlay);
    combined.insert(combined.end(), part2.begin(), part2.end());

    assert(CpioArchive::LooksLikeNewc(combined));
    std::vector<CpioEntry> entries;
    std::string err;
    assert(CpioArchive::Parse(combined, entries, err));
    const CpioEntry* init_e = CpioArchive::FindEntry(entries, "/init");
    const CpioEntry* su_e = CpioArchive::FindEntry(entries, "sbin/su");
    const CpioEntry* bk_e = CpioArchive::FindEntry(entries, ".backup/.magisk");
    assert(init_e && init_e->data.size() == 4);
    assert(su_e && su_e->IsSymlink());
    assert(bk_e && std::string(bk_e->data.begin(), bk_e->data.end()) == "MAGISK");
    std::cout << "[PASS] Test 2: SVR4 newc CPIO parser & concatenated ramdisk overlays\n";
}

// Test 3: Direct ARM64 Image.gz Kernel Boot (DTB pointer check + UART + PSCI SYSTEM_OFF)
void TestCompressedArm64KernelDirectBoot() {
    CodeBlobBuilder cb;
    const size_t ok_off = cb.AddString("[KERNEL] booted via Image.gz\n");
    const size_t fail_off = cb.AddString("[KERNEL] DTB bad!\n");

    cb.insns.push_back(LdrW(1, 0, 0));       // ldr w1, [x0]
    cb.insns.push_back(Movz(2, 0x0DD0u, 0));
    cb.insns.push_back(Movk(2, 0xEDFEu, 1)); // 0xEDFE0DD0 (big-endian FDT magic)
    cb.insns.push_back(0x6B02003Fu);         // cmp w1, w2
    const size_t bne_idx = cb.insns.size();
    cb.insns.push_back(0);
    cb.EmitAdrPlaceholder(11, ok_off);
    const size_t b_print_idx = cb.insns.size();
    cb.insns.push_back(0);
    const size_t fail_idx = cb.insns.size();
    cb.EmitAdrPlaceholder(11, fail_off);

    const size_t print_idx = cb.insns.size();
    EmitImm64(cb.insns, 10, kPl011UartBase);
    cb.insns.push_back(0x3840156Cu); // ldrb w12, [x11], #1
    cb.insns.push_back(Cbz64(12, 3));
    cb.insns.push_back(Strb(12, 10, 0));
    cb.insns.push_back(B(-3));
    cb.insns.push_back(Movz(0, 0x0008u, 0));
    cb.insns.push_back(Movk(0, 0x8400u, 1)); // PSCI_SYSTEM_OFF
    cb.insns.push_back(Hvc(0));

    cb.insns[bne_idx] = BCond(1u, static_cast<int32_t>(fail_idx - bne_idx)); // NE
    cb.insns[b_print_idx] = B(static_cast<int32_t>(print_idx - b_print_idx));

    std::vector<uint8_t> code_blob = cb.Finalize();
    std::vector<uint8_t> arm64_image(64u + code_blob.size(), 0u);
    uint32_t hdr_branch = B(16); // B +64 past header
    std::memcpy(arm64_image.data(), &hdr_branch, 4);
    arm64_image[8] = 0x00u; arm64_image[9] = 0x00u; arm64_image[10] = 0x08u; // text_offset=0x80000
    arm64_image[56] = 'A'; arm64_image[57] = 'R'; arm64_image[58] = 'M'; arm64_image[59] = 0x64u;
    std::memcpy(arm64_image.data() + 64u, code_blob.data(), code_blob.size());

    std::vector<uint8_t> gz_kernel = GzipVec(arm64_image);
    std::vector<uint8_t> boot_bytes = BuildBootImgV2(gz_kernel, {}, "loglevel=7");

    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);

    std::vector<std::string> uart_lines;
    VirtualMachineSkeleton vm([&](const std::string& l) { uart_lines.push_back(l); });

    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);
    std::string booted_target;
    assert(vm.BootGuest(false, booted_target, err) == VmError::Ok);
    assert(booted_target == "arm64-kernel");

    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.CpuState().halted);
    const std::string uart = vm.Uart().CapturedOutput();
    assert(uart.find("[KERNEL] booted via Image.gz") != std::string::npos);
    std::cout << "[PASS] Test 3: Direct Image.gz ARM64 kernel boot + DTB check + PSCI poweroff\n";
}

// Test 4: Real EL0 /magiskinit -> execve("/system/bin/sh") -> Interactive Shell Prompt
void TestEl0MagiskInitToShellPrompt() {
    std::vector<uint8_t> magiskinit_elf;
    {
        CodeBlobBuilder cb;
        const size_t path_bk = cb.AddString("/.backup/.magisk");
        const size_t msg_ok = cb.AddString("[magiskinit] su root active\n");
        const size_t sh_path = cb.AddString("/system/bin/sh");

        cb.insns.push_back(Movz(0, 0, 0));
        cb.EmitAdrPlaceholder(1, path_bk);
        cb.insns.push_back(Movz(2, 0, 0));
        cb.insns.push_back(Movz(3, 0, 0));
        cb.insns.push_back(Movz(8, 56u, 0)); // __NR_openat
        cb.insns.push_back(Svc(0));

        cb.insns.push_back(Movz(8, 57u, 0)); // __NR_close
        cb.insns.push_back(Svc(0));

        cb.insns.push_back(Movz(0, 1u, 0));
        cb.EmitAdrPlaceholder(1, msg_ok);
        cb.insns.push_back(Movz(2, 28u, 0));
        cb.insns.push_back(Movz(8, 64u, 0)); // __NR_write
        cb.insns.push_back(Svc(0));

        cb.EmitAdrPlaceholder(0, sh_path);
        cb.insns.push_back(Movz(1, 0, 0));
        cb.insns.push_back(Movz(2, 0, 0));
        cb.insns.push_back(Movz(8, 221u, 0)); // __NR_execve
        cb.insns.push_back(Svc(0));

        cb.insns.push_back(Movz(0, 42u, 0));
        cb.insns.push_back(Movz(8, 94u, 0)); // __NR_exit_group fallback
        cb.insns.push_back(Svc(0));

        magiskinit_elf = BuildMinimalAArch64Elf64(cb.Finalize());
    }

    std::vector<uint8_t> sh_elf;
    {
        CodeBlobBuilder cb;
        const size_t prompt_off = cb.AddString("haseeb:/ # ");
        const size_t uid_off = cb.AddString("uid=0(root)\n");
        const size_t bye_off = cb.AddString("bye\n");
        const size_t nl_off = cb.AddString("\n");

        cb.insns.push_back(SubImm64(31, 31, 512u)); // sub sp, sp, #512

        cb.insns.push_back(AddImm64(0, 31, 0));
        cb.insns.push_back(Movz(8, 160u, 0)); // __NR_uname
        cb.insns.push_back(Svc(0));

        cb.insns.push_back(Movz(0, 1u, 0));
        cb.EmitAdrPlaceholder(1, prompt_off);
        cb.insns.push_back(Movz(2, 11u, 0));
        cb.insns.push_back(Movz(8, 64u, 0));
        cb.insns.push_back(Svc(0));

        // loop_read: read(0, sp + 400, 64)
        const size_t loop_idx = cb.insns.size();
        cb.insns.push_back(Movz(0, 0u, 0));
        cb.insns.push_back(AddImm64(1, 31, 400u));
        cb.insns.push_back(Movz(2, 64u, 0));
        cb.insns.push_back(Movz(8, 63u, 0)); // __NR_read
        cb.insns.push_back(Svc(0));

        cb.insns.push_back(Ldrb(10, 31, 400u));

        // 'u' -> write(1, uts.release at sp+130, 15) + "\n"
        cb.insns.push_back(CmpImm64(10, static_cast<uint16_t>('u')));
        const size_t b_not_u = cb.insns.size();
        cb.insns.push_back(0);
        cb.insns.push_back(Movz(0, 1u, 0));
        cb.insns.push_back(AddImm64(1, 31, 130u));
        cb.insns.push_back(Movz(2, 15u, 0));
        cb.insns.push_back(Movz(8, 64u, 0));
        cb.insns.push_back(Svc(0));
        cb.insns.push_back(Movz(0, 1u, 0));
        cb.EmitAdrPlaceholder(1, nl_off);
        cb.insns.push_back(Movz(2, 1u, 0));
        cb.insns.push_back(Movz(8, 64u, 0));
        cb.insns.push_back(Svc(0));
        const size_t b_after_u = cb.insns.size();
        cb.insns.push_back(0);

        // 'i' -> write(1, "uid=0(root)\n", 12)
        const size_t check_i_idx = cb.insns.size();
        cb.insns.push_back(CmpImm64(10, static_cast<uint16_t>('i')));
        const size_t b_not_i = cb.insns.size();
        cb.insns.push_back(0);
        cb.insns.push_back(Movz(0, 1u, 0));
        cb.EmitAdrPlaceholder(1, uid_off);
        cb.insns.push_back(Movz(2, 12u, 0));
        cb.insns.push_back(Movz(8, 64u, 0));
        cb.insns.push_back(Svc(0));
        const size_t b_after_i = cb.insns.size();
        cb.insns.push_back(0);

        // 'e' -> write(1, "bye\n", 4); exit_group(0)
        const size_t check_e_idx = cb.insns.size();
        cb.insns.push_back(CmpImm64(10, static_cast<uint16_t>('e')));
        const size_t b_not_e = cb.insns.size();
        cb.insns.push_back(0);
        cb.insns.push_back(Movz(0, 1u, 0));
        cb.EmitAdrPlaceholder(1, bye_off);
        cb.insns.push_back(Movz(2, 4u, 0));
        cb.insns.push_back(Movz(8, 64u, 0));
        cb.insns.push_back(Svc(0));
        cb.insns.push_back(Movz(0, 0u, 0));
        cb.insns.push_back(Movz(8, 94u, 0));
        cb.insns.push_back(Svc(0));

        const size_t next_idx = cb.insns.size();
        cb.insns.push_back(B(static_cast<int32_t>(loop_idx - next_idx)));

        cb.insns[b_not_u] = BCond(1u, static_cast<int32_t>(check_i_idx - b_not_u));
        cb.insns[b_after_u] = B(static_cast<int32_t>(loop_idx - b_after_u));
        cb.insns[b_not_i] = BCond(1u, static_cast<int32_t>(check_e_idx - b_not_i));
        cb.insns[b_after_i] = B(static_cast<int32_t>(loop_idx - b_after_i));
        cb.insns[b_not_e] = BCond(1u, static_cast<int32_t>(next_idx - b_not_e));

        sh_elf = BuildMinimalAArch64Elf64(cb.Finalize());
    }

    std::vector<uint8_t> cpio_magisk = CpioArchive::Build({
        MakeCpio(".backup", 0040755u),
        MakeCpio(".backup/.magisk", 0100644u,
                 {'K', 'E', 'E', 'P', 'V', 'E', 'R', 'I', 'T', 'Y', '=', '1'}),
        MakeCpio("magiskinit", 0100755u, magiskinit_elf),
    });
    std::vector<uint8_t> cpio_sh = CpioArchive::Build({
        MakeCpio("system", 0040755u),
        MakeCpio("system/bin", 0040755u),
        MakeCpio("system/bin/sh", 0100755u, sh_elf),
    });
    std::vector<uint8_t> rd_combined = Lz4FVec(cpio_magisk);
    std::vector<uint8_t> rd_part2 = GzipVec(cpio_sh);
    rd_combined.insert(rd_combined.end(), rd_part2.begin(), rd_part2.end());

    std::vector<uint8_t> boot_bytes = BuildBootImgV2({}, rd_combined, "androidboot.selinux=permissive");
    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);
    assert(parsed.magisk_detected);

    VirtualMachineSkeleton vm;
    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);

    std::string target;
    assert(vm.BootGuest(true, target, err) == VmError::Ok);
    assert(target == "/magiskinit");

    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.Supervisor()->ActiveBinary() == "/system/bin/sh");
    assert(vm.CpuState().stop_reason == CpuStopReason::WfiWait);
    assert(vm.CpuState().waiting_for_interrupt);

    std::string out1 = vm.Uart().CapturedOutput();
    assert(out1.find("[magiskinit] su root active") != std::string::npos);
    assert(out1.find("haseeb:/ # ") != std::string::npos);

    vm.Uart().PushRxString("uname\nid\nexit\n");
    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.CpuState().halted);
    assert(vm.Supervisor()->Exited());
    assert(vm.Supervisor()->ExitStatus() == 0);

    std::string out2 = vm.Uart().CapturedOutput();
    assert(out2.find("5.10.209-haseeb") != std::string::npos);
    assert(out2.find("uid=0(root)") != std::string::npos);
    assert(out2.find("bye") != std::string::npos);
    std::cout << "[PASS] Test 4: EL0 /magiskinit -> execve(/system/bin/sh) -> interactive UART shell\n";
}

// Test 5: PT_PHDR + PT_TLS ELF loading, file-backed mmap/mprotect DBT+TLB coherency,
// A6/A7 syscalls (fcntl/pread64/dirfd/readlinkat/eventfd2/epoll/memfd/socketpair/prctl),
// and compact [FAIL]/[SYS]/[TRACE] UART dump on non-zero exit.
void TestElfPhdrTlsMmapCoherencyAndSyscalls() {
    // 1. Build a mapped 8192-byte guest data/code file (/system/lib64/payload.bin)
    //    Page 0 (0..4095): "HELLO_MAP"
    //    Page 1 (4096..8191): AArch64 function: MOVZ X0, #0x42 ; RET (0xD65F03C0)
    std::vector<uint8_t> payload(8192u, 0u);
    const char kMarker[] = "HELLO_MAP";
    std::memcpy(payload.data(), kMarker, sizeof(kMarker) - 1u);
    auto put_le32 = [&](size_t off, uint32_t v) {
        payload[off + 0] = static_cast<uint8_t>(v & 0xFFu);
        payload[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        payload[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        payload[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    };
    put_le32(4096u, Movz(0, 0x42u));
    put_le32(4100u, 0xD65F03C0u); // RET

    // 2. Build EL0 /init ELF64 with 3 phdrs: PT_PHDR, PT_LOAD, PT_TLS(p_align=64)
    CodeBlobBuilder cb;
    const size_t path_sysbin = cb.AddString("/system/bin");
    const size_t rel_sh = cb.AddString("sh");
    const size_t path_link = cb.AddString("/sbin/su");
    const size_t path_payload = cb.AddString("/system/lib64/payload.bin");
    const size_t ok_msg = cb.AddString("[A7-OK]\n");

    // openat(AT_FDCWD, "/system/bin", O_RDONLY | O_DIRECTORY) -> x20 = dirfd
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_sysbin);
    cb.insns.push_back(Movz(2, 0));
    cb.insns.push_back(Movz(3, 0));
    cb.insns.push_back(Movz(8, 56u)); // openat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F4u); // MOV X20, X0

    // fcntl(x20, F_DUPFD_CLOEXEC=1030, 10) -> x21 >= 10
    cb.insns.push_back(0xAA1403E0u); // MOV X0, X20
    cb.insns.push_back(Movz(1, 1030u));
    cb.insns.push_back(Movz(2, 10u));
    cb.insns.push_back(Movz(8, 25u)); // fcntl
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F5u); // MOV X21, X0

    // newfstatat(x21, "sh", sp-256, 0) via dirfd
    cb.insns.push_back(SubImm64(31, 31, 512u));
    cb.insns.push_back(0xAA1503E0u); // MOV X0, X21
    cb.EmitAdrPlaceholder(1, rel_sh);
    cb.insns.push_back(AddImm64(2, 31, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 79u)); // newfstatat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t b_fail1 = cb.insns.size(); cb.insns.push_back(0);

    // readlinkat(AT_FDCWD, "/sbin/su", sp+256, 64)
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_link);
    cb.insns.push_back(AddImm64(2, 31, 256u));
    cb.insns.push_back(Movz(3, 64u));
    cb.insns.push_back(Movz(8, 78u)); // readlinkat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 11u)); // "/magiskinit" len 11
    const size_t b_fail2 = cb.insns.size(); cb.insns.push_back(0);

    // eventfd2(3, 0) + read(efd, sp+320, 8)
    cb.insns.push_back(Movz(0, 3u));
    cb.insns.push_back(Movz(1, 0u));
    cb.insns.push_back(Movz(8, 19u)); // eventfd2
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(AddImm64(1, 31, 320u));
    cb.insns.push_back(Movz(2, 8u));
    cb.insns.push_back(Movz(8, 63u)); // read
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 8u));
    const size_t b_fail3 = cb.insns.size(); cb.insns.push_back(0);

    // epoll_create1(0) -> x0 >= 3
    cb.insns.push_back(Movz(0, 0u));
    cb.insns.push_back(Movz(8, 20u)); // epoll_create1
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t b_fail4 = cb.insns.size(); cb.insns.push_back(0); // B.LT check

    // memfd_create("x", 1) + ftruncate(fd, 4096) + pwrite64/pread64
    cb.EmitAdrPlaceholder(0, rel_sh);
    cb.insns.push_back(Movz(1, 1u));
    cb.insns.push_back(Movz(8, 279u)); // memfd_create
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F6u); // MOV X22, X0
    cb.insns.push_back(Movz(1, 4096u));
    cb.insns.push_back(Movz(8, 46u)); // ftruncate
    cb.insns.push_back(Svc(0));

    // openat("/system/lib64/payload.bin") -> x23
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_payload);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u)); // openat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F7u); // MOV X23, X0

    // pread64(x23, sp+336, 9, 0)
    cb.insns.push_back(0xAA1703E0u); // MOV X0, X23
    cb.insns.push_back(AddImm64(1, 31, 336u));
    cb.insns.push_back(Movz(2, 9u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 67u)); // pread64
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(Ldrb(10, 31, 336u));
    cb.insns.push_back(CmpImm64(10, static_cast<uint16_t>('H')));
    const size_t b_fail5 = cb.insns.size(); cb.insns.push_back(0);

    // Reserve 2 pages with PROT_NONE=0, MAP_PRIVATE|MAP_ANONYMOUS=0x22 -> x24
    cb.insns.push_back(Movz(0, 0u));
    cb.insns.push_back(Movz(1, 8192u));
    cb.insns.push_back(Movz(2, 0u));    // PROT_NONE
    cb.insns.push_back(Movz(3, 0x22u)); // MAP_PRIVATE | MAP_ANON
    EmitImm64(cb.insns, 4, static_cast<uint64_t>(-1));
    cb.insns.push_back(Movz(5, 0u));
    cb.insns.push_back(Movz(8, 222u)); // mmap
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F8u); // MOV X24, X0

    // File-backed MAP_FIXED over x24+4096 at file offset=4096, PROT_READ (1)
    cb.insns.push_back(AddImm64(0, 24, 4096u));
    cb.insns.push_back(Movz(1, 4096u));
    cb.insns.push_back(Movz(2, 1u));    // PROT_READ
    cb.insns.push_back(Movz(3, 0x12u)); // MAP_PRIVATE | MAP_FIXED
    cb.insns.push_back(0xAA1703E4u);    // MOV X4, X23
    cb.insns.push_back(Movz(5, 4096u)); // offset=4096
    cb.insns.push_back(Movz(8, 222u));  // mmap
    cb.insns.push_back(Svc(0));

    // mprotect(x24+4096, 4096, PROT_READ|PROT_EXEC=5), then BLR (x24+4096) -> expect x0 == 0x42
    cb.insns.push_back(AddImm64(0, 24, 4096u));
    cb.insns.push_back(Movz(1, 4096u));
    cb.insns.push_back(Movz(2, 5u));
    cb.insns.push_back(Movz(8, 226u)); // mprotect
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(AddImm64(9, 24, 4096u));
    cb.insns.push_back(0xD63F0120u); // BLR X9
    cb.insns.push_back(CmpImm64(0, 0x42u));
    const size_t b_fail6 = cb.insns.size(); cb.insns.push_back(0);

    // socketpair(AF_UNIX=1, SOCK_STREAM=1, 0, sp+352)
    cb.insns.push_back(Movz(0, 1u));
    cb.insns.push_back(Movz(1, 1u));
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(AddImm64(3, 31, 352u));
    cb.insns.push_back(Movz(8, 199u)); // socketpair
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t b_fail7 = cb.insns.size(); cb.insns.push_back(0);

    // prctl(PR_SET_VMA=0x53564d41, 0, x24, 8192, path_payload) -> 0
    EmitImm64(cb.insns, 0, 0x53564d41ULL);
    cb.insns.push_back(Movz(1, 0u));
    cb.insns.push_back(0xAA1803E2u); // MOV X2, X24
    cb.insns.push_back(Movz(3, 4096u));
    cb.EmitAdrPlaceholder(4, path_payload);
    cb.insns.push_back(Movz(8, 167u)); // prctl
    cb.insns.push_back(Svc(0));

    // sigaltstack(nullptr, sp+368) -> expect 0 and ss_flags == 2 (SS_DISABLE)
    cb.insns.push_back(Movz(0, 0u));
    cb.insns.push_back(AddImm64(1, 31, 368u));
    cb.insns.push_back(Movz(8, 132u)); // sigaltstack
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t b_fail8 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(LdrW(10, 31, 376u)); // old_ss.ss_flags at offset 8
    cb.insns.push_back(CmpImm64(10, 2u));
    const size_t b_fail9 = cb.insns.size(); cb.insns.push_back(0);

    // sigaltstack({x24, 0, 8192}, nullptr) -> 0
    auto str_x = [](uint8_t xt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xF9000000u | (static_cast<uint32_t>((imm_bytes / 8u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (xt & 31u);
    };
    auto str_w = [](uint8_t wt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xB9000000u | (static_cast<uint32_t>((imm_bytes / 4u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
    };
    cb.insns.push_back(str_x(24, 31, 408u));
    cb.insns.push_back(str_w(31, 31, 416u)); // flags = 0
    cb.insns.push_back(Movz(10, 8192u));
    cb.insns.push_back(str_x(10, 31, 424u));
    cb.insns.push_back(AddImm64(0, 31, 408u));
    cb.insns.push_back(Movz(1, 0u));
    cb.insns.push_back(Movz(8, 132u)); // sigaltstack
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t b_fail10 = cb.insns.size(); cb.insns.push_back(0);

    // Success banner then intentional exit_group(1) to verify [FAIL]/[SYS]/[TRACE]
    cb.insns.push_back(Movz(0, 1u));
    cb.EmitAdrPlaceholder(1, ok_msg);
    cb.insns.push_back(Movz(2, 8u));
    cb.insns.push_back(Movz(8, 64u)); // write
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(Movz(0, 1u));
    cb.insns.push_back(Movz(8, 94u)); // exit_group(1)
    cb.insns.push_back(Svc(0));

    const size_t fail_idx = cb.insns.size();
    cb.insns.push_back(Movz(0, 99u));
    cb.insns.push_back(Movz(8, 94u));
    cb.insns.push_back(Svc(0));

    cb.insns[b_fail1] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail1));
    cb.insns[b_fail2] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail2));
    cb.insns[b_fail3] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail3));
    cb.insns[b_fail4] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - b_fail4));
    cb.insns[b_fail5] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail5));
    cb.insns[b_fail6] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail6));
    cb.insns[b_fail7] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail7));
    cb.insns[b_fail8] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail8));
    cb.insns[b_fail9] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail9));
    cb.insns[b_fail10] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - b_fail10));

    // Wrap blob into ELF64 with 3 Phdrs: PT_PHDR, PT_LOAD, PT_TLS(align=64)
    std::vector<uint8_t> code_and_data = cb.Finalize();
    constexpr uint64_t kBaseVa = 0x0000000000400000ULL;
    constexpr uint64_t kPhOff = 64ULL;
    constexpr uint16_t kPhNum = 3u;
    constexpr uint64_t kCodeOff = 0x200ULL;
    const uint64_t file_size = kCodeOff + code_and_data.size();
    std::vector<uint8_t> elf(file_size, 0u);
    elf[0] = 0x7Fu; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2u; elf[5] = 1u; elf[6] = 1u;
    auto w16 = [&](size_t off, uint16_t v) {
        elf[off] = static_cast<uint8_t>(v & 0xFFu);
        elf[off + 1] = static_cast<uint8_t>(v >> 8);
    };
    auto w32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) elf[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
    };
    auto w64 = [&](size_t off, uint64_t v) {
        for (int i = 0; i < 8; ++i) elf[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
    };
    w16(16, 2u); w16(18, 183u); w32(20, 1u);
    w64(24, kBaseVa + kCodeOff);
    w64(32, kPhOff);
    w16(52, 64u); w16(54, 56u); w16(56, kPhNum);
    // Phdr 0: PT_PHDR (type=6)
    size_t p0 = kPhOff;
    w32(p0 + 0, 6u); w32(p0 + 4, 4u);
    w64(p0 + 8, kPhOff); w64(p0 + 16, kBaseVa + kPhOff); w64(p0 + 24, kBaseVa + kPhOff);
    w64(p0 + 32, kPhNum * 56ULL); w64(p0 + 40, kPhNum * 56ULL); w64(p0 + 48, 8ULL);
    // Phdr 1: PT_LOAD (type=1)
    size_t p1 = kPhOff + 56u;
    w32(p1 + 0, 1u); w32(p1 + 4, 7u);
    w64(p1 + 8, 0ULL); w64(p1 + 16, kBaseVa); w64(p1 + 24, kBaseVa);
    w64(p1 + 32, file_size); w64(p1 + 40, file_size + 4096ULL); w64(p1 + 48, 4096ULL);
    // Phdr 2: PT_TLS (type=7, p_align=64)
    size_t p2 = kPhOff + 112u;
    w32(p2 + 0, 7u); w32(p2 + 4, 4u);
    w64(p2 + 8, kCodeOff); w64(p2 + 16, kBaseVa + kCodeOff); w64(p2 + 24, kBaseVa + kCodeOff);
    w64(p2 + 32, 32ULL); w64(p2 + 40, 64ULL); w64(p2 + 48, 64ULL);
    std::memcpy(elf.data() + kCodeOff, code_and_data.data(), code_and_data.size());

    std::vector<uint8_t> rd = GzipVec(CpioArchive::Build({
        MakeCpio("init", 0100755u, elf),
        MakeCpio("sbin", 0040755u),
        MakeCpio("sbin/su", 0120777u, {'/', 'm', 'a', 'g', 'i', 's', 'k', 'i', 'n', 'i', 't'}),
        MakeCpio("system", 0040755u),
        MakeCpio("system/bin", 0040755u),
        MakeCpio("system/bin/sh", 0100755u, {'E', 'L', 'F'}),
        MakeCpio("system/lib64", 0040755u),
        MakeCpio("system/lib64/payload.bin", 0100644u, payload),
    }));

    std::vector<uint8_t> boot_bytes = BuildBootImgV2({}, rd, "androidboot.selinux=permissive");
    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);

    VirtualMachineSkeleton vm;
    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);

    std::string target;
    assert(vm.BootGuest(false, target, err) == VmError::Ok);
    assert(target == "/init");

    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.CpuState().halted);
    assert(vm.Supervisor()->Exited());
    assert(vm.Supervisor()->ExitStatus() == 1);

    const std::string uart = vm.Uart().CapturedOutput();
    assert(uart.find("[A7-OK]") != std::string::npos);
    assert(uart.find("[FAIL]") != std::string::npos);
    assert(uart.find("[SYS]") != std::string::npos);
    assert(uart.find("[TRACE]") != std::string::npos);
    std::cout << "[PASS] Test 5: PT_PHDR/PT_TLS, mmap/mprotect DBT coherency, A6/A7 syscalls & failure trace\n";
}

// Test 6: Unique per-file st_ino across fstat/newfstatat/statx, /proc/self/fd/<fd> & /proc/self/exe readlinkat,
// sysinfo(179), and rt_tgsigqueueinfo(240) without ENOSYS.
void TestUniqueInodesProcSelfFdAndSigQueue() {
    auto ldr_x = [](uint8_t xt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xF9400000u | (static_cast<uint32_t>((imm_bytes / 8u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (xt & 31u);
    };
    auto str_x = [](uint8_t xt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xF9000000u | (static_cast<uint32_t>((imm_bytes / 8u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (xt & 31u);
    };
    auto cmp_x = [](uint8_t xn, uint8_t xm) -> uint32_t {
        return 0xEB00001Fu | (static_cast<uint32_t>(xm & 31u) << 16) |
               (static_cast<uint32_t>(xn & 31u) << 5);
    };

    CodeBlobBuilder cb;
    const size_t path_lib_a = cb.AddString("/system/lib64/liba.so");
    const size_t path_lib_b = cb.AddString("/system/lib64/libb.so");
    const size_t path_exe = cb.AddString("/proc/self/exe");
    // Ensure 8-byte alignment isn't needed for LdrX (unaligned ok in VM), exact 16 bytes "/proc/self/fd/0\0"
    const size_t tmpl_proc_fd = cb.AddString("/proc/self/fd/0");
    const size_t ok_msg = cb.AddString("[INODE-PROC-OK]\n");

    cb.insns.push_back(SubImm64(31, 31, 1024u));

    // x20 = openat(AT_FDCWD, "/system/lib64/liba.so", O_RDONLY)
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_lib_a);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F4u); // MOV X20, X0

    // x21 = openat(AT_FDCWD, "/system/lib64/libb.so", O_RDONLY)
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_lib_b);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(0xAA0003F5u); // MOV X21, X0

    // fstat(x20, sp+0), fstat(x21, sp+128)
    cb.insns.push_back(0xAA1403E0u); // MOV X0, X20
    cb.insns.push_back(AddImm64(1, 31, 0u));
    cb.insns.push_back(Movz(8, 80u)); // fstat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f1 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(0xAA1503E0u); // MOV X0, X21
    cb.insns.push_back(AddImm64(1, 31, 128u));
    cb.insns.push_back(Movz(8, 80u)); // fstat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f2 = cb.insns.size(); cb.insns.push_back(0);

    // Check st_ino(liba) != 0, st_ino(libb) != 0, and st_ino(liba) != st_ino(libb)
    cb.insns.push_back(ldr_x(22, 31, 8u));   // ino_a
    cb.insns.push_back(ldr_x(23, 31, 136u)); // ino_b
    cb.insns.push_back(Cbz64(22, 0));
    const size_t f3 = cb.insns.size() - 1u;
    cb.insns.push_back(Cbz64(23, 0));
    const size_t f4 = cb.insns.size() - 1u;
    cb.insns.push_back(cmp_x(22, 23));
    const size_t f5 = cb.insns.size(); cb.insns.push_back(0); // BEQ -> fail

    // newfstatat(AT_FDCWD, "/system/lib64/libb.so", sp+256, 0) -> st_ino must equal ino_b (x23)
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_lib_b);
    cb.insns.push_back(AddImm64(2, 31, 256u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 79u)); // newfstatat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(ldr_x(10, 31, 264u));
    cb.insns.push_back(cmp_x(10, 23));
    const size_t f6 = cb.insns.size(); cb.insns.push_back(0); // BNE -> fail

    // statx(AT_FDCWD, "/system/lib64/libb.so", 0, 0x7FF, sp+512) -> stx_ino@32 must equal ino_b (x23)
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_lib_b);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0x7FFu));
    cb.insns.push_back(AddImm64(4, 31, 512u));
    cb.insns.push_back(Movz(8, 291u)); // statx
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f7 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(ldr_x(10, 31, 544u)); // sp + 512 + 32
    cb.insns.push_back(cmp_x(10, 23));
    const size_t f8 = cb.insns.size(); cb.insns.push_back(0);

    // Format "/proc/self/fd/<x21>" at sp+896 and call readlinkat -> len == 19 ("/system/lib64/libb.so")
    cb.EmitAdrPlaceholder(9, tmpl_proc_fd);
    cb.insns.push_back(ldr_x(10, 9, 0u));
    cb.insns.push_back(str_x(10, 31, 896u));
    cb.insns.push_back(ldr_x(10, 9, 8u));
    cb.insns.push_back(str_x(10, 31, 904u));
    cb.insns.push_back(AddImm64(10, 21, static_cast<uint16_t>('0')));
    cb.insns.push_back(Strb(10, 31, 910u));

    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.insns.push_back(AddImm64(1, 31, 896u));
    cb.insns.push_back(AddImm64(2, 31, 768u));
    cb.insns.push_back(Movz(3, 128u));
    cb.insns.push_back(Movz(8, 78u)); // readlinkat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 21u)); // "/system/lib64/libb.so" length is 21
    const size_t f9 = cb.insns.size(); cb.insns.push_back(0);

    // readlinkat("/proc/self/exe") -> len == 5 ("/init")
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, path_exe);
    cb.insns.push_back(AddImm64(2, 31, 768u));
    cb.insns.push_back(Movz(3, 128u));
    cb.insns.push_back(Movz(8, 78u)); // readlinkat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 5u));
    const size_t f10 = cb.insns.size(); cb.insns.push_back(0);

    // sysinfo(sp+768) -> 0
    cb.insns.push_back(AddImm64(0, 31, 768u));
    cb.insns.push_back(Movz(8, 179u)); // sysinfo
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f11 = cb.insns.size(); cb.insns.push_back(0);

    // rt_tgsigqueueinfo(1, 1, 0, 0) -> 0 (not ENOSYS)
    cb.insns.push_back(Movz(0, 1u));
    cb.insns.push_back(Movz(1, 1u));
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 240u)); // rt_tgsigqueueinfo
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f12 = cb.insns.size(); cb.insns.push_back(0);

    // Print "[INODE-PROC-OK]\n" and send rt_tgsigqueueinfo(1, 1, SIGABRT=6, 0)
    cb.insns.push_back(Movz(0, 1u));
    cb.EmitAdrPlaceholder(1, ok_msg);
    cb.insns.push_back(Movz(2, 16u));
    cb.insns.push_back(Movz(8, 64u)); // write
    cb.insns.push_back(Svc(0));

    cb.insns.push_back(Movz(0, 1u));
    cb.insns.push_back(Movz(1, 1u));
    cb.insns.push_back(Movz(2, 6u)); // SIGABRT
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 240u)); // rt_tgsigqueueinfo
    cb.insns.push_back(Svc(0));

    const size_t fail_idx = cb.insns.size();
    cb.insns.push_back(Movz(0, 98u));
    cb.insns.push_back(Movz(8, 94u));
    cb.insns.push_back(Svc(0));

    cb.insns[f1] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f1));
    cb.insns[f2] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f2));
    cb.insns[f3] = Cbz64(22, static_cast<int32_t>(fail_idx - f3));
    cb.insns[f4] = Cbz64(23, static_cast<int32_t>(fail_idx - f4));
    cb.insns[f5] = BCond(0u /* EQ */, static_cast<int32_t>(fail_idx - f5));
    cb.insns[f6] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f6));
    cb.insns[f7] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f7));
    cb.insns[f8] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f8));
    cb.insns[f9] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f9));
    cb.insns[f10] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f10));
    cb.insns[f11] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f11));
    cb.insns[f12] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f12));

    std::vector<uint8_t> init_elf = BuildMinimalAArch64Elf64(cb.Finalize());
    std::vector<uint8_t> rd = GzipVec(CpioArchive::Build({
        MakeCpio("init", 0100755u, init_elf),
        MakeCpio("system", 0040755u),
        MakeCpio("system/lib64", 0040755u),
        MakeCpio("system/lib64/liba.so", 0100644u, {'A', 'A', 'A', 'A'}),
        MakeCpio("system/lib64/libb.so", 0100644u, {'B', 'B', 'B', 'B'}),
    }));

    std::vector<uint8_t> boot_bytes = BuildBootImgV2({}, rd, "androidboot.selinux=permissive");
    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);

    VirtualMachineSkeleton vm;
    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);

    std::string target;
    assert(vm.BootGuest(false, target, err) == VmError::Ok);
    assert(target == "/init");

    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.CpuState().halted);
    assert(vm.Supervisor()->Exited());
    assert(vm.Supervisor()->ExitStatus() == 134); // 128 + SIGABRT(6)

    const std::string uart = vm.Uart().CapturedOutput();
    assert(uart.find("[INODE-PROC-OK]") != std::string::npos);
    assert(uart.find("[SIGNAL] pid=1 sig=6") != std::string::npos);
    assert(uart.find("[SYS-ENOSYS]") == std::string::npos);
    std::cout << "[PASS] Test 6: Unique per-file st_ino, /proc/self/fd readlinkat, sysinfo & rt_tgsigqueueinfo\n";
}

// Test 7: Android FirstStageMount DT/fstab, SELinux sysfs + xattr, dup3 stdio redirection,
// capget, PR_CAPBSET_READ, and AF_NETLINK socket/bind.
void TestFirstStageMountSelinuxXattrDup3CapNetlink() {
    auto ldr_x = [](uint8_t xt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xF9400000u | (static_cast<uint32_t>((imm_bytes / 8u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (xt & 31u);
    };
    auto str_w = [](uint8_t wt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xB9000000u | (static_cast<uint32_t>((imm_bytes / 4u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
    };
    auto ldr_w = [](uint8_t wt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xB9400000u | (static_cast<uint32_t>((imm_bytes / 4u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
    };

    CodeBlobBuilder cb;
    const size_t p_dt_compat = cb.AddString("/proc/device-tree/firmware/android/compatible");
    const size_t p_fstab = cb.AddString("/fstab.virt");
    const size_t p_selinux_dir = cb.AddString("/sys/fs/selinux");
    const size_t p_selinux_load = cb.AddString("/sys/fs/selinux/load");
    const size_t p_kmsg = cb.AddString("/dev/kmsg");
    const size_t p_proc_attr_exec = cb.AddString("/proc/self/attr/exec");
    const size_t p_vda = cb.AddString("/dev/block/vda");
    const size_t kmsg_msg = cb.AddString("KMSG-DUP\n");
    const size_t xattr_name = cb.AddString("security.selinux");
    const size_t xattr_val = cb.AddString("u:object_r:rootfs:s0");
    const size_t ok_msg = cb.AddString("[INIT-STAGE1-OK]\n");

    cb.insns.push_back(SubImm64(31, 31, 1024u));

    // 1. openat("/proc/device-tree/firmware/android/compatible") + read -> >= 16 bytes, starts with 'a'
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_dt_compat);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u)); // openat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f1 = cb.insns.size(); cb.insns.push_back(0); // LT -> fail
    cb.insns.push_back(0xAA0003F4u); // MOV X20, X0
    cb.insns.push_back(AddImm64(1, 31, 0u));
    cb.insns.push_back(Movz(2, 32u));
    cb.insns.push_back(Movz(8, 63u)); // read
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 16u));
    const size_t f2 = cb.insns.size(); cb.insns.push_back(0); // LT -> fail
    cb.insns.push_back(Ldrb(10, 31, 0u));
    cb.insns.push_back(CmpImm64(10, static_cast<uint16_t>('a')));
    const size_t f3 = cb.insns.size(); cb.insns.push_back(0); // NE -> fail

    // 2. openat("/fstab.virt") + read -> >= 20 bytes
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_fstab);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f4 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(AddImm64(1, 31, 64u));
    cb.insns.push_back(Movz(2, 128u));
    cb.insns.push_back(Movz(8, 63u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 20u));
    const size_t f5 = cb.insns.size(); cb.insns.push_back(0);

    // 3. statfs("/sys/fs/selinux", sp+256) -> f_type == 0xF97CFF8C
    cb.EmitAdrPlaceholder(0, p_selinux_dir);
    cb.insns.push_back(AddImm64(1, 31, 256u));
    cb.insns.push_back(Movz(8, 43u)); // statfs
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f6 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(ldr_x(10, 31, 256u));
    EmitImm64(cb.insns, 11, 0xF97CFF8CULL);
    cb.insns.push_back(0xEB0B015Fu); // CMP X10, X11
    const size_t f7 = cb.insns.size(); cb.insns.push_back(0);

    // 4. openat("/sys/fs/selinux/load", O_WRONLY=1) + write(fd, "POLICY", 6) -> 6
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_selinux_load);
    cb.insns.push_back(Movz(2, 1u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f8 = cb.insns.size(); cb.insns.push_back(0);
    cb.EmitAdrPlaceholder(1, ok_msg);
    cb.insns.push_back(Movz(2, 6u));
    cb.insns.push_back(Movz(8, 64u)); // write
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 6u));
    const size_t f9 = cb.insns.size(); cb.insns.push_back(0);

    // 5. lsetxattr("/fstab.virt", "security.selinux", "u:object_r:rootfs:s0\0", 21, 0) + lgetxattr
    cb.EmitAdrPlaceholder(0, p_fstab);
    cb.EmitAdrPlaceholder(1, xattr_name);
    cb.EmitAdrPlaceholder(2, xattr_val);
    cb.insns.push_back(Movz(3, 21u));
    cb.insns.push_back(Movz(4, 0u));
    cb.insns.push_back(Movz(8, 6u)); // lsetxattr
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f10 = cb.insns.size(); cb.insns.push_back(0);

    cb.EmitAdrPlaceholder(0, p_fstab);
    cb.EmitAdrPlaceholder(1, xattr_name);
    cb.insns.push_back(AddImm64(2, 31, 400u));
    cb.insns.push_back(Movz(3, 64u));
    cb.insns.push_back(Movz(8, 9u)); // lgetxattr
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 21u));
    const size_t f11 = cb.insns.size(); cb.insns.push_back(0);

    // 6. capget({0x20080522, 0}, sp+528) -> 0, eff != 0
    EmitImm64(cb.insns, 10, 0x20080522ULL);
    cb.insns.push_back(str_w(10, 31, 512u));
    cb.insns.push_back(str_w(31, 31, 516u)); // pid = 0
    cb.insns.push_back(AddImm64(0, 31, 512u));
    cb.insns.push_back(AddImm64(1, 31, 528u));
    cb.insns.push_back(Movz(8, 90u)); // capget
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f12 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(ldr_w(10, 31, 528u));
    cb.insns.push_back(CmpImm64(10, 0u));
    const size_t f13 = cb.insns.size(); cb.insns.push_back(0); // EQ -> fail

    // 7. prctl(PR_CAPBSET_READ=23, 0) == 1 and prctl(23, 60) == -22
    cb.insns.push_back(Movz(0, 23u));
    cb.insns.push_back(Movz(1, 0u));
    cb.insns.push_back(Movz(8, 167u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 1u));
    const size_t f14 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(Movz(0, 23u));
    cb.insns.push_back(Movz(1, 60u));
    cb.insns.push_back(Movz(8, 167u));
    cb.insns.push_back(Svc(0));
    EmitImm64(cb.insns, 11, static_cast<uint64_t>(-22));
    cb.insns.push_back(0xEB0B001Fu); // CMP X0, X11
    const size_t f15 = cb.insns.size(); cb.insns.push_back(0);

    // 8. socket(AF_NETLINK=16, SOCK_RAW=3, 15) + bind(fd, {16,0,1,1}, 12)
    cb.insns.push_back(Movz(0, 16u));
    cb.insns.push_back(Movz(1, 3u));
    cb.insns.push_back(Movz(2, 15u));
    cb.insns.push_back(Movz(8, 198u)); // socket
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f16 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(Movz(10, 16u)); // nl_family=AF_NETLINK
    cb.insns.push_back(str_w(10, 31, 600u));
    cb.insns.push_back(Movz(10, 1u));
    cb.insns.push_back(str_w(10, 31, 604u)); // nl_pid=1
    cb.insns.push_back(str_w(10, 31, 608u)); // nl_groups=1
    cb.insns.push_back(AddImm64(1, 31, 600u));
    cb.insns.push_back(Movz(2, 12u));
    cb.insns.push_back(Movz(8, 200u)); // bind
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f17 = cb.insns.size(); cb.insns.push_back(0);

    // 9. Print [INIT-STAGE1-OK], then dup3(kmsg_fd, 1, 0) and write(1, "KMSG-DUP\n", 9) -> [KMSG] KMSG-DUP
    cb.insns.push_back(Movz(0, 1u));
    cb.EmitAdrPlaceholder(1, ok_msg);
    cb.insns.push_back(Movz(2, 17u));
    cb.insns.push_back(Movz(8, 64u));
    cb.insns.push_back(Svc(0));

    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_kmsg);
    cb.insns.push_back(Movz(2, 1u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u)); // openat(/dev/kmsg)
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(Movz(1, 1u));  // newfd = 1 (stdout)
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(8, 24u)); // dup3(kmsg_fd, 1, 0)
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 1u));
    const size_t f18 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(Movz(0, 1u));
    cb.EmitAdrPlaceholder(1, kmsg_msg);
    cb.insns.push_back(Movz(2, 9u));
    cb.insns.push_back(Movz(8, 64u)); // write(1, "KMSG-DUP\n", 9)
    cb.insns.push_back(Svc(0));

    // 10. /proc/self/attr/exec write + readback + statx(/dev/block/vda).stx_rdev_major == 254
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_proc_attr_exec);
    cb.insns.push_back(Movz(2, 2u)); // O_RDWR
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u)); // openat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f19 = cb.insns.size(); cb.insns.push_back(0);
    cb.EmitAdrPlaceholder(1, xattr_val);
    cb.insns.push_back(Movz(2, 20u));
    cb.insns.push_back(Movz(8, 64u)); // write
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 20u));
    const size_t f20 = cb.insns.size(); cb.insns.push_back(0);

    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_vda);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0x7FFu));
    cb.insns.push_back(AddImm64(4, 31, 640u));
    cb.insns.push_back(Movz(8, 291u)); // statx
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f21 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(ldr_w(10, 31, 640u + 128u)); // stx_rdev_major
    cb.insns.push_back(CmpImm64(10, 254u));
    const size_t f22 = cb.insns.size(); cb.insns.push_back(0);

    // 11. getpriority(0, 0) == 20, getcpu(sp+900, sp+904, 0) == 0, waitid(P_ALL=0,0,sp+912,4|1) == -10
    cb.insns.push_back(Movz(0, 0u));
    cb.insns.push_back(Movz(1, 0u));
    cb.insns.push_back(Movz(8, 141u)); // getpriority
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 20u));
    const size_t f23 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(AddImm64(0, 31, 900u));
    cb.insns.push_back(AddImm64(1, 31, 904u));
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(8, 168u)); // getcpu
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f24 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(Movz(0, 0u));
    cb.insns.push_back(Movz(1, 0u));
    cb.insns.push_back(AddImm64(2, 31, 912u));
    cb.insns.push_back(Movz(3, 5u)); // WEXITED | WNOHANG
    cb.insns.push_back(Movz(4, 0u));
    cb.insns.push_back(Movz(8, 95u)); // waitid
    cb.insns.push_back(Svc(0));
    EmitImm64(cb.insns, 11, static_cast<uint64_t>(-10));
    cb.insns.push_back(0xEB0B001Fu); // CMP X0, X11
    const size_t f25 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(Movz(0, 0u));
    cb.insns.push_back(Movz(8, 94u)); // exit_group(0)
    cb.insns.push_back(Svc(0));

    const size_t fail_idx = cb.insns.size();
    cb.insns.push_back(Movz(0, 97u));
    cb.insns.push_back(Movz(8, 94u));
    cb.insns.push_back(Svc(0));

    cb.insns[f1] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f1));
    cb.insns[f2] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f2));
    cb.insns[f3] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f3));
    cb.insns[f4] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f4));
    cb.insns[f5] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f5));
    cb.insns[f6] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f6));
    cb.insns[f7] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f7));
    cb.insns[f8] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f8));
    cb.insns[f9] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f9));
    cb.insns[f10] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f10));
    cb.insns[f11] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f11));
    cb.insns[f12] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f12));
    cb.insns[f13] = BCond(0u /* EQ */, static_cast<int32_t>(fail_idx - f13));
    cb.insns[f14] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f14));
    cb.insns[f15] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f15));
    cb.insns[f16] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f16));
    cb.insns[f17] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f17));
    cb.insns[f18] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f18));
    cb.insns[f19] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f19));
    cb.insns[f20] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f20));
    cb.insns[f21] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f21));
    cb.insns[f22] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f22));
    cb.insns[f23] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f23));
    cb.insns[f24] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f24));
    cb.insns[f25] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f25));

    std::vector<uint8_t> init_elf = BuildMinimalAArch64Elf64(cb.Finalize());
    std::vector<uint8_t> rd = GzipVec(CpioArchive::Build({
        MakeCpio("init", 0100755u, init_elf),
    }));

    std::vector<uint8_t> boot_bytes = BuildBootImgV2({}, rd, "androidboot.hardware=virt androidboot.selinux=permissive");
    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);

    VirtualMachineSkeleton vm;
    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);

    std::string target;
    assert(vm.BootGuest(false, target, err) == VmError::Ok);
    assert(target == "/init");

    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.CpuState().halted);
    assert(vm.Supervisor()->Exited());
    assert(vm.Supervisor()->ExitStatus() == 0);

    const std::string uart = vm.Uart().CapturedOutput();
    assert(uart.find("[INIT-STAGE1-OK]") != std::string::npos);
    assert(uart.find("[KMSG] KMSG-DUP") != std::string::npos);
    std::cout << "[PASS] Test 7: FirstStageMount DT/fstab, SELinux sysfs+xattr, dup3 stdio, capget & AF_NETLINK\n";
}

// Test 8: Single-NUL DT vbmeta/compatible (15 bytes), distinct /dev/block/by-name/* rdev minors,
// /dev/pmsg0 -> [PMSG], mount(40) dir registration, and [REGS]/[BT] diagnostics on abort.
void TestDtSingleNulByNamePmsgMountAndDiag() {
    auto ldr_w = [](uint8_t wt, uint8_t xn, uint16_t imm_bytes) -> uint32_t {
        return 0xB9400000u | (static_cast<uint32_t>((imm_bytes / 4u) & 0xFFFu) << 10) |
               (static_cast<uint32_t>(xn & 31u) << 5) | (wt & 31u);
    };

    CodeBlobBuilder cb;
    const size_t p_vb_compat = cb.AddString("/proc/device-tree/firmware/android/vbmeta/compatible");
    const size_t p_by_sys = cb.AddString("/dev/block/by-name/system");
    const size_t p_by_vnd = cb.AddString("/dev/block/by-name/vendor");
    const size_t p_pmsg = cb.AddString("/dev/pmsg0");
    const size_t p_mnt_src = cb.AddString("/dev/block/by-name/system");
    const size_t p_mnt_tgt = cb.AddString("/mnt/test_stage2");
    const size_t p_fs_type = cb.AddString("ext4");
    const size_t pmsg_text = cb.AddString("PMSG-TEST-OK\n");
    const size_t ok_msg = cb.AddString("[DT-PMSG-MNT-OK]\n");

    cb.insns.push_back(SubImm64(31, 31, 1024u));

    // 1. read(/proc/device-tree/firmware/android/vbmeta/compatible) == 15 ("android,vbmeta\0")
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_vb_compat);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u)); // openat
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f1 = cb.insns.size(); cb.insns.push_back(0);
    cb.insns.push_back(AddImm64(1, 31, 0u));
    cb.insns.push_back(Movz(2, 64u));
    cb.insns.push_back(Movz(8, 63u)); // read
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 15u));
    const size_t f2 = cb.insns.size(); cb.insns.push_back(0); // NE -> fail

    // 2. statx(/dev/block/by-name/system) vs statx(/dev/block/by-name/vendor) distinct stx_rdev_minor
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_by_sys);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0x7FFu));
    cb.insns.push_back(AddImm64(4, 31, 128u));
    cb.insns.push_back(Movz(8, 291u)); // statx
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f3 = cb.insns.size(); cb.insns.push_back(0);

    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_by_vnd);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0x7FFu));
    cb.insns.push_back(AddImm64(4, 31, 400u));
    cb.insns.push_back(Movz(8, 291u)); // statx
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f4 = cb.insns.size(); cb.insns.push_back(0);

    cb.insns.push_back(ldr_w(10, 31, 128u + 132u)); // system stx_rdev_minor
    cb.insns.push_back(ldr_w(11, 31, 400u + 132u)); // vendor stx_rdev_minor
    cb.insns.push_back(0x6B0B015Fu); // CMP W10, W11
    const size_t f5 = cb.insns.size(); cb.insns.push_back(0); // EQ -> fail

    // 3. openat(/dev/pmsg0) + write("PMSG-TEST-OK\n", 13) -> 13
    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_pmsg);
    cb.insns.push_back(Movz(2, 1u));
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(8, 56u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 3u));
    const size_t f6 = cb.insns.size(); cb.insns.push_back(0);
    cb.EmitAdrPlaceholder(1, pmsg_text);
    cb.insns.push_back(Movz(2, 13u));
    cb.insns.push_back(Movz(8, 64u));
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 13u));
    const size_t f7 = cb.insns.size(); cb.insns.push_back(0);

    // 4. mount("/dev/block/by-name/system", "/mnt/test_stage2", "ext4", 0, 0) == 0 & statx("/mnt/test_stage2") == 0
    cb.EmitAdrPlaceholder(0, p_mnt_src);
    cb.EmitAdrPlaceholder(1, p_mnt_tgt);
    cb.EmitAdrPlaceholder(2, p_fs_type);
    cb.insns.push_back(Movz(3, 0u));
    cb.insns.push_back(Movz(4, 0u));
    cb.insns.push_back(Movz(8, 40u)); // mount
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f8 = cb.insns.size(); cb.insns.push_back(0);

    EmitImm64(cb.insns, 0, static_cast<uint64_t>(-100));
    cb.EmitAdrPlaceholder(1, p_mnt_tgt);
    cb.insns.push_back(Movz(2, 0u));
    cb.insns.push_back(Movz(3, 0x7FFu));
    cb.insns.push_back(AddImm64(4, 31, 680u));
    cb.insns.push_back(Movz(8, 291u)); // statx("/mnt/test_stage2")
    cb.insns.push_back(Svc(0));
    cb.insns.push_back(CmpImm64(0, 0u));
    const size_t f9 = cb.insns.size(); cb.insns.push_back(0);

    // Emit [DT-PMSG-MNT-OK]
    cb.insns.push_back(Movz(0, 1u));
    cb.EmitAdrPlaceholder(1, ok_msg);
    cb.insns.push_back(Movz(2, 17u));
    cb.insns.push_back(Movz(8, 64u));
    cb.insns.push_back(Svc(0));

    // Deliberately trigger SIGABRT via tgkill(1, 1, 6) to verify [REGS] & [BT] diagnostics
    cb.insns.push_back(0xAA1F03FDu); // MOV X29, XZR (clean frame chain end)
    cb.insns.push_back(Movz(0, 1u));
    cb.insns.push_back(Movz(1, 1u));
    cb.insns.push_back(Movz(2, 6u));
    cb.insns.push_back(Movz(8, 131u)); // tgkill
    cb.insns.push_back(Svc(0));

    const size_t fail_idx = cb.insns.size();
    cb.insns.push_back(Movz(0, 88u));
    cb.insns.push_back(Movz(8, 94u));
    cb.insns.push_back(Svc(0));

    cb.insns[f1] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f1));
    cb.insns[f2] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f2));
    cb.insns[f3] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f3));
    cb.insns[f4] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f4));
    cb.insns[f5] = BCond(0u /* EQ */, static_cast<int32_t>(fail_idx - f5));
    cb.insns[f6] = BCond(11u /* LT */, static_cast<int32_t>(fail_idx - f6));
    cb.insns[f7] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f7));
    cb.insns[f8] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f8));
    cb.insns[f9] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f9));

    std::vector<uint8_t> init_elf = BuildMinimalAArch64Elf64(cb.Finalize());
    std::vector<uint8_t> rd = GzipVec(CpioArchive::Build({
        MakeCpio("init", 0100755u, init_elf),
    }));

    std::vector<uint8_t> boot_bytes = BuildBootImgV2({}, rd, "androidboot.hardware=virt");
    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);

    VirtualMachineSkeleton vm;
    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);

    std::string target;
    assert(vm.BootGuest(false, target, err) == VmError::Ok);
    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.CpuState().halted);
    assert(vm.Supervisor()->Exited());
    assert(vm.Supervisor()->ExitStatus() == 134); // 128 + SIGABRT

    const std::string uart = vm.Uart().CapturedOutput();
    assert(uart.find("[DT-PMSG-MNT-OK]") != std::string::npos);
    assert(uart.find("[PMSG] PMSG-TEST-OK") != std::string::npos);
    assert(uart.find("[REGS] PC=") != std::string::npos);
    assert(uart.find("[BT] #00 ") != std::string::npos);
    std::cout << "[PASS] Test 8: Single-NUL DT vbmeta/compatible, distinct by-name rdev, /dev/pmsg0, mount & [REGS]/[BT]\n";
}

// Test 9: MAP_FIXED_NOREPLACE returns -EEXIST (-17) on overlapping PROT_NONE/mapped ranges,
// and BL/BLR calls emit [CALL] entries on failure diagnostics.
void TestMmapFixedNoreplaceAndCallTrace() {
    auto bl = [](int32_t rel_insns) -> uint32_t {
        return 0x94000000u | (static_cast<uint32_t>(rel_insns) & 0x03FFFFFFu);
    };
    constexpr uint32_t kRet = 0xD65F03C0u;

    CodeBlobBuilder cb;
    const size_t ok_msg = cb.AddString("[MMAP-NOREPLACE-OK]\n");

    // Helper call target at start, skipped via B helper_skip
    cb.insns.push_back(B(2));
    const size_t helper_idx = cb.insns.size();
    cb.insns.push_back(kRet);

    // 1. mmap(0x1100000000, 4096, PROT_NONE=0, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE=0x100022, -1, 0)
    EmitImm64(cb.insns, 0, 0x1100000000ULL);
    cb.insns.push_back(Movz(1, 4096u));
    cb.insns.push_back(Movz(2, 0u));
    EmitImm64(cb.insns, 3, 0x100022ULL);
    EmitImm64(cb.insns, 4, static_cast<uint64_t>(-1));
    cb.insns.push_back(Movz(5, 0u));
    cb.insns.push_back(Movz(8, 222u)); // mmap
    cb.insns.push_back(Svc(0));
    EmitImm64(cb.insns, 10, 0x1100000000ULL);
    cb.insns.push_back(0xEB0A001Fu); // CMP X0, X10
    const size_t f1 = cb.insns.size(); cb.insns.push_back(0);

    // 2. Second mmap at same addr with MAP_FIXED_NOREPLACE must return -17 (-EEXIST)
    EmitImm64(cb.insns, 0, 0x1100000000ULL);
    cb.insns.push_back(Movz(1, 4096u));
    cb.insns.push_back(Movz(2, 3u)); // PROT_READ | PROT_WRITE
    EmitImm64(cb.insns, 3, 0x100022ULL);
    EmitImm64(cb.insns, 4, static_cast<uint64_t>(-1));
    cb.insns.push_back(Movz(5, 0u));
    cb.insns.push_back(Movz(8, 222u));
    cb.insns.push_back(Svc(0));
    EmitImm64(cb.insns, 10, static_cast<uint64_t>(-17));
    cb.insns.push_back(0xEB0A001Fu); // CMP X0, X10
    const size_t f2 = cb.insns.size(); cb.insns.push_back(0);

    // Emit success banner and exercise BL so [CALL] ring has an entry before tgkill(6)
    cb.insns.push_back(Movz(0, 1u));
    cb.EmitAdrPlaceholder(1, ok_msg);
    cb.insns.push_back(Movz(2, 20u));
    cb.insns.push_back(Movz(8, 64u));
    cb.insns.push_back(Svc(0));

    EmitImm64(cb.insns, 0, 0x12345678ULL);
    EmitImm64(cb.insns, 1, 0xCAFEBABEULL);
    const size_t call_idx = cb.insns.size();
    cb.insns.push_back(bl(static_cast<int32_t>(helper_idx - call_idx)));

    cb.insns.push_back(0xAA1F03FDu); // MOV X29, XZR
    cb.insns.push_back(Movz(0, 1u));
    cb.insns.push_back(Movz(1, 1u));
    cb.insns.push_back(Movz(2, 6u));
    cb.insns.push_back(Movz(8, 131u)); // tgkill
    cb.insns.push_back(Svc(0));

    const size_t fail_idx = cb.insns.size();
    cb.insns.push_back(Movz(0, 89u));
    cb.insns.push_back(Movz(8, 94u));
    cb.insns.push_back(Svc(0));

    cb.insns[f1] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f1));
    cb.insns[f2] = BCond(1u /* NE */, static_cast<int32_t>(fail_idx - f2));

    std::vector<uint8_t> init_elf = BuildMinimalAArch64Elf64(cb.Finalize());
    std::vector<uint8_t> rd = GzipVec(CpioArchive::Build({
        MakeCpio("init", 0100755u, init_elf),
    }));

    std::vector<uint8_t> boot_bytes = BuildBootImgV2({}, rd, "androidboot.hardware=virt");
    ParsedBootImage parsed;
    std::string err;
    assert(BootImageParser::ParseBootBytes(boot_bytes, parsed, err) == VmError::Ok);

    VirtualMachineSkeleton vm;
    MachineBootConfig cfg;
    cfg.ram_mb = 64u;
    assert(vm.InitializeAndStage(cfg, &parsed, err) == VmError::Ok);

    std::string target;
    assert(vm.BootGuest(false, target, err) == VmError::Ok);
    assert(vm.StepGuest(50000ULL) == VmError::Ok);
    assert(vm.Supervisor()->Exited());
    assert(vm.Supervisor()->ExitStatus() == 134);

    const std::string uart = vm.Uart().CapturedOutput();
    assert(uart.find("[MMAP-NOREPLACE-OK]") != std::string::npos);
    assert(uart.find("[CALL]") != std::string::npos);
    assert(uart.find("x0=0x12345678") != std::string::npos);
    assert(uart.find("x1=0xcafebabe") != std::string::npos);
    std::cout << "[PASS] Test 9: MAP_FIXED_NOREPLACE (-EEXIST) & [CALL] diagnostics\n";
}

} // namespace

int main() {
    TestCompressionAndBootInspection();
    TestCpioArchive();
    TestCompressedArm64KernelDirectBoot();
    TestEl0MagiskInitToShellPrompt();
    TestElfPhdrTlsMmapCoherencyAndSyscalls();
    TestUniqueInodesProcSelfFdAndSigQueue();
    TestFirstStageMountSelinuxXattrDup3CapNetlink();
    TestDtSingleNulByNamePmsgMountAndDiag();
    TestMmapFixedNoreplaceAndCallTrace();
    std::cout << "ALL M4 KERNEL & INIT BOOT TESTS PASSED.\n";
    return 0;
}
