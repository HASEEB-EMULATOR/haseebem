#include "haseeb/engine_runtime.hpp"
#include "haseeb/guest_vfs_bridge.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>

namespace {

void PrintUsage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " --system <system.img> [options]\n"
              << "Options:\n"
              << "  --system <path>       Path to Android system.img (required)\n"
              << "  --boot <path>         Optional boot.img path\n"
              << "  --max-insns <N>       Instruction budget (default: 50000000)\n"
              << "  --work-dir <dir>      Runtime working directory (default: /tmp/haseeb_vm_host_<pid>)\n"
              << "  --ram-mb <N>          Guest RAM in MiB (default: 1024)\n"
              << "  --api <N>             Guest API level (default: 29)\n"
              << "  --width <N>           Display width (default: 720)\n"
              << "  --height <N>          Display height (default: 1560)\n"
              << "  --dpi <N>             Display DPI (default: 320)\n"
              << "  --timeout-sec <N>     Wall-clock safety timeout in seconds (default: 300)\n"
              << "  --help                Show this help\n";
}

bool ShouldStreamStdout(const std::string& level, const std::string& msg) {
    if (level == "UART" || level == "ERROR" || level == "WARN") return true;
    if (msg.rfind("[KMSG]", 0) == 0 || msg.rfind("[SYS", 0) == 0 ||
        msg.rfind("[TRAP]", 0) == 0 || msg.rfind("[FAIL]", 0) == 0 ||
        msg.rfind("[CALL]", 0) == 0 || msg.rfind("[REGS]", 0) == 0 ||
        msg.rfind("[BT]", 0) == 0 || msg.rfind("[CODE]", 0) == 0 ||
        msg.rfind("[SIGNAL]", 0) == 0 || msg.rfind("[TRACE]", 0) == 0 ||
        msg.rfind("[SELF-TEST]", 0) == 0) {
        return true;
    }
    return level == "INFO";
}

} // namespace

int main(int argc, char** argv) {
    std::string system_path;
    std::string boot_path;
    std::string work_dir;
    uint64_t max_insns = 50000000ULL;
    int ram_mb = 1024;
    int api = 29;
    int width = 720;
    int height = 1560;
    int dpi = 320;
    int timeout_sec = 300;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto need_val = [&](const char* flag) -> const char* {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << "\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (arg == "--help" || arg == "-h") {
            PrintUsage(argv[0]);
            return 0;
        } else if (arg == "--system") {
            system_path = need_val("--system");
        } else if (arg == "--boot") {
            boot_path = need_val("--boot");
        } else if (arg == "--max-insns") {
            max_insns = std::strtoull(need_val("--max-insns"), nullptr, 10);
        } else if (arg == "--work-dir") {
            work_dir = need_val("--work-dir");
        } else if (arg == "--ram-mb") {
            ram_mb = std::atoi(need_val("--ram-mb"));
        } else if (arg == "--api") {
            api = std::atoi(need_val("--api"));
        } else if (arg == "--width") {
            width = std::atoi(need_val("--width"));
        } else if (arg == "--height") {
            height = std::atoi(need_val("--height"));
        } else if (arg == "--dpi") {
            dpi = std::atoi(need_val("--dpi"));
        } else if (arg == "--timeout-sec") {
            timeout_sec = std::atoi(need_val("--timeout-sec"));
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            PrintUsage(argv[0]);
            return 2;
        }
    }

    if (system_path.empty()) {
        std::cerr << "Error: --system <image> is required\n";
        PrintUsage(argv[0]);
        return 2;
    }

    if (work_dir.empty()) {
        work_dir = "/tmp/haseeb_vm_host_" + std::to_string(static_cast<long>(::getpid()));
    }
    if (!haseeb::vm::GuestVfsBridge::EnsureDirectoryTree(work_dir)) {
        std::cerr << "Error: failed to create work directory: " << work_dir << "\n";
        return 3;
    }

    auto& runtime = haseeb::engine::EngineRuntime::Instance();
    std::atomic<bool> saw_trap{false};

    runtime.SetLogCallback([&](const std::string& level,
                               const std::string& msg,
                               const std::string& formatted_line) {
        if (msg.rfind("[TRAP]", 0) == 0 || msg.rfind("[FAIL]", 0) == 0 ||
            level == "ERROR") {
            saw_trap.store(true);
        }
        if (ShouldStreamStdout(level, msg)) {
            std::cout << formatted_line << '\n';
            if (level == "ERROR" || msg.rfind("[TRAP]", 0) == 0 ||
                msg.rfind("[FAIL]", 0) == 0 || msg.rfind("[KMSG]", 0) == 0) {
                std::cout.flush();
            }
        }
    });

    if (runtime.SetPath(work_dir) != haseeb::vm::VmError::Ok) {
        std::cerr << "Error: EngineRuntime::SetPath failed\n";
        return 3;
    }

    if (!boot_path.empty()) {
        if (runtime.LoadBootImage(boot_path) != haseeb::vm::VmError::Ok) {
            std::cerr << "Error: EngineRuntime::LoadBootImage failed\n";
            return 3;
        }
    }

    if (runtime.LoadSystemImage(system_path) != haseeb::vm::VmError::Ok) {
        std::cerr << "Error: EngineRuntime::LoadSystemImage failed\n";
        return 3;
    }

    haseeb::engine::GuestConfig cfg;
    cfg.api_level = api;
    cfg.width = width;
    cfg.height = height;
    cfg.dpi = dpi;
    cfg.ram_mb = ram_mb;
    runtime.ConfigureGuestProps(cfg);

    // Exercise the headless ANativeWindow null framebuffer sink stub cleanly
    ANativeWindow headless_window{};
    runtime.AttachSurface(&headless_window);

    runtime.SetMaxInstructions(max_insns);
    if (runtime.Start(api, width, height, dpi, ram_mb) != haseeb::vm::VmError::Ok) {
        std::cerr << "Error: EngineRuntime::Start failed\n";
        runtime.Stop();
        return 4;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    bool timed_out = false;
    bool standby_abort = false;

    while (runtime.IsRunning()) {
        const std::string stage = runtime.BootStage();
        if (stage == "STANDBY") {
            standby_abort = true;
            break;
        }
        if (timeout_sec > 0 && std::chrono::steady_clock::now() >= deadline) {
            timed_out = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    const std::string final_stage = runtime.BootStage();
    const std::string last_trap = runtime.LastTrapSummary();
    const int exit_code = runtime.LastExitCode();
    const uint64_t insns = runtime.InstructionsExecuted();

    runtime.Stop();

    std::cout << "[HOST] host_api=" << android_get_device_api_level()
              << " stage=" << final_stage
              << " insns=" << insns
              << " exit_code=" << exit_code
              << " timed_out=" << (timed_out ? 1 : 0)
              << " trap=\"" << last_trap << "\"\n";
    std::cout.flush();

    if (saw_trap.load() || !last_trap.empty() || exit_code != 0 ||
        final_stage == "TRAPPED" || final_stage == "STUB_TRAP" ||
        standby_abort || timed_out) {
        return 1;
    }
    return 0;
}
