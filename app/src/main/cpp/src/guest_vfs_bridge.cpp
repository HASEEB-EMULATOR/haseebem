#include "haseeb/guest_vfs_bridge.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace haseeb::vm {

namespace {

std::vector<std::string> SplitSafeSegments(const std::string& rel) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < rel.size()) {
        while (i < rel.size() && rel[i] == '/') ++i;
        size_t j = i;
        while (j < rel.size() && rel[j] != '/') ++j;
        if (j > i) {
            const std::string seg = rel.substr(i, j - i);
            if (seg == "..") {
                if (!out.empty()) out.pop_back();
            } else if (seg != ".") {
                out.push_back(seg);
            }
        }
        i = j;
    }
    return out;
}

} // namespace

bool GuestVfsBridge::EnsureDirectoryTree(const std::string& host_dir) {
    if (host_dir.empty()) return false;
    std::string cur;
    for (size_t i = 0; i < host_dir.size(); ++i) {
        cur.push_back(host_dir[i]);
        if (host_dir[i] == '/' || i + 1u == host_dir.size()) {
            if (cur == "/") continue;
            struct stat st{};
            if (::stat(cur.c_str(), &st) != 0) {
                if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool GuestVfsBridge::MapGuestStoragePath(const std::string& host_root,
                                         const std::string& norm_guest_path,
                                         std::string& out_host_path,
                                         std::string& out_rel) {
    if (host_root.empty()) return false;
    std::string tail;
    if (norm_guest_path == "/storage/emulated/0" || norm_guest_path == "/sdcard" ||
        norm_guest_path == "/data/media/0") {
        tail.clear();
    } else if (norm_guest_path.rfind("/storage/emulated/0/", 0) == 0) {
        tail = norm_guest_path.substr(std::strlen("/storage/emulated/0/"));
    } else if (norm_guest_path.rfind("/sdcard/", 0) == 0) {
        tail = norm_guest_path.substr(std::strlen("/sdcard/"));
    } else if (norm_guest_path.rfind("/data/media/0/", 0) == 0) {
        tail = norm_guest_path.substr(std::strlen("/data/media/0/"));
    } else {
        return false;
    }

    const auto segs = SplitSafeSegments(tail);
    out_rel.clear();
    out_host_path = host_root;
    while (out_host_path.size() > 1u && out_host_path.back() == '/') {
        out_host_path.pop_back();
    }
    for (const auto& s : segs) {
        if (!out_rel.empty()) out_rel.push_back('/');
        out_rel += s;
        out_host_path.push_back('/');
        out_host_path += s;
    }
    return true;
}

bool GuestVfsBridge::ListHostDirectory(const std::string& host_dir,
                                       std::vector<std::string>& out_children) {
    out_children.clear();
    DIR* dir = ::opendir(host_dir.c_str());
    if (!dir) return false;
    while (struct dirent* ent = ::readdir(dir)) {
        const std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        out_children.push_back(name);
    }
    ::closedir(dir);
    std::sort(out_children.begin(), out_children.end());
    return true;
}

bool GuestVfsBridge::ReadHostFileBytes(const std::string& host_path,
                                       std::vector<uint8_t>& out_data) {
    std::ifstream ifs(host_path, std::ios::binary | std::ios::ate);
    if (!ifs.good()) return false;
    const std::streamsize sz = ifs.tellg();
    if (sz < 0) return false;
    out_data.resize(static_cast<size_t>(sz));
    if (sz > 0) {
        ifs.seekg(0, std::ios::beg);
        if (!ifs.read(reinterpret_cast<char*>(out_data.data()), sz)) {
            out_data.clear();
            return false;
        }
    }
    return true;
}

bool GuestVfsBridge::TryResolveSpecialVfs(const std::string& norm_path,
                                          const std::string& host_storage_root,
                                          PhoneHardwareHub* hw,
                                          haseeb::prop::PropertyAreaManager* prop_mgr,
                                          uint64_t ram_bytes,
                                          std::vector<uint8_t>& out_data,
                                          bool& out_is_dir,
                                          std::vector<std::string>& out_children) {
    out_data.clear();
    out_children.clear();
    out_is_dir = false;

    // 1. /proc/cpuinfo & /proc/meminfo
    if (norm_path == "/proc/cpuinfo") {
        std::ostringstream oss;
        for (int i = 0; i < 4; ++i) {
            oss << "processor\t: " << i << "\n"
                << "BogoMIPS\t: 38.40\n"
                << "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics\n"
                << "CPU implementer\t: 0x41\n"
                << "CPU architecture: 8\n"
                << "CPU variant\t: 0x1\n"
                << "CPU part\t: 0xd0b\n"
                << "CPU revision\t: 0\n\n";
        }
        oss << "Hardware\t: Haseeb Virtual ARM64 Board\n";
        const std::string text = oss.str();
        out_data.assign(text.begin(), text.end());
        return true;
    }
    if (norm_path == "/proc/meminfo") {
        const uint64_t kb = ram_bytes / 1024ULL;
        const uint64_t avail_kb = (kb * 3ULL) / 4ULL;
        std::ostringstream oss;
        oss << "MemTotal:       " << kb << " kB\n"
            << "MemFree:        " << (kb / 2ULL) << " kB\n"
            << "MemAvailable:   " << avail_kb << " kB\n"
            << "Buffers:        " << 16384 << " kB\n"
            << "Cached:         " << 65536 << " kB\n";
        const std::string text = oss.str();
        out_data.assign(text.begin(), text.end());
        return true;
    }
    if (norm_path == "/proc/mounts" || norm_path == "/proc/self/mounts" || norm_path == "/proc/self/mountinfo") {
        const std::string mounts = (norm_path == "/proc/self/mountinfo")
            ? "1 1 0:1 / / rw,relatime - rootfs rootfs rw\n"
              "2 1 0:2 / /system ro,relatime - ext4 /dev/block/by-name/system ro\n"
              "3 1 0:3 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
              "4 1 0:4 / /sys rw,nosuid,nodev,noexec - sysfs sysfs rw\n"
              "5 1 0:5 / /dev rw,nosuid - tmpfs tmpfs rw\n"
              "6 1 0:6 / /sys/fs/selinux rw,nosuid,noexec - selinuxfs selinuxfs rw\n"
              "7 1 0:7 / /data rw,nosuid,nodev - tmpfs tmpfs rw\n"
              "8 1 0:8 / /storage/emulated/0 rw,nosuid,nodev - sdcardfs /storage/emulated/0 rw\n"
            : "rootfs / rootfs rw 0 0\n"
              "/dev/block/by-name/system /system ext4 ro,relatime 0 0\n"
              "proc /proc proc rw,nosuid,nodev,noexec 0 0\n"
              "sysfs /sys sysfs rw,nosuid,nodev,noexec 0 0\n"
              "tmpfs /dev tmpfs rw,nosuid 0 0\n"
              "selinuxfs /sys/fs/selinux selinuxfs rw,nosuid,noexec 0 0\n"
              "tmpfs /data tmpfs rw,nosuid,nodev 0 0\n"
              "sdcardfs /storage/emulated/0 sdcardfs rw,nosuid,nodev 0 0\n";
        out_data.assign(mounts.begin(), mounts.end());
        return true;
    }
    if (norm_path == "/proc/filesystems") {
        const std::string fs = "nodev\tsysfs\nnodev\trootfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tselinuxfs\n\text4\n\tf2fs\n";
        out_data.assign(fs.begin(), fs.end());
        return true;
    }
    if (norm_path == "/proc/stat") {
        const std::string st = "cpu  1000 0 500 50000 0 0 0 0 0 0\n"
                               "cpu0 250 0 125 12500 0 0 0 0 0 0\n"
                               "cpu1 250 0 125 12500 0 0 0 0 0 0\n"
                               "cpu2 250 0 125 12500 0 0 0 0 0 0\n"
                               "cpu3 250 0 125 12500 0 0 0 0 0 0\n"
                               "intr 100\nctxt 500\nbtime 1700000000\nprocesses 10\nprocs_running 1\n";
        out_data.assign(st.begin(), st.end());
        return true;
    }
    if (norm_path == "/proc/uptime") {
        const std::string up = "10.00 35.00\n";
        out_data.assign(up.begin(), up.end());
        return true;
    }
    if (norm_path == "/proc/loadavg") {
        const std::string la = "0.10 0.08 0.05 1/16 10\n";
        out_data.assign(la.begin(), la.end());
        return true;
    }
    if (norm_path == "/proc/device-tree") {
        out_is_dir = true;
        out_children = {"firmware", "chosen", "compatible", "model"};
        return true;
    }
    if (norm_path == "/proc/device-tree/compatible") {
        static constexpr char kCompat[] = "linux,dummy-virt";
        out_data.assign(kCompat, kCompat + sizeof(kCompat));
        return true;
    }
    if (norm_path == "/proc/device-tree/model") {
        static constexpr char kModel[] = "Haseeb Virtual ARM64 Board";
        out_data.assign(kModel, kModel + sizeof(kModel));
        return true;
    }
    if (norm_path == "/proc/device-tree/chosen") {
        out_is_dir = true;
        out_children = {"name"};
        return true;
    }
    if (norm_path == "/proc/device-tree/chosen/name") {
        static constexpr char kChosen[] = "chosen";
        out_data.assign(kChosen, kChosen + sizeof(kChosen));
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware") {
        out_is_dir = true;
        out_children = {"android"};
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android") {
        out_is_dir = true;
        out_children = {"compatible", "name", "vbmeta"};
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/compatible") {
        static constexpr char kFwCompat[] = "android,firmware";
        out_data.assign(kFwCompat, kFwCompat + sizeof(kFwCompat));
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/name") {
        static constexpr char kFwName[] = "android";
        out_data.assign(kFwName, kFwName + sizeof(kFwName));
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/vbmeta") {
        out_is_dir = true;
        out_children = {"compatible", "parts", "name", "status"};
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/vbmeta/compatible") {
        static constexpr char kVbCompat[] = "android,vbmeta";
        out_data.assign(kVbCompat, kVbCompat + sizeof(kVbCompat));
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/vbmeta/parts") {
        static constexpr char kVbParts[] = "vbmeta,boot,system,vendor,product,system_ext,odm";
        out_data.assign(kVbParts, kVbParts + sizeof(kVbParts));
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/vbmeta/name") {
        static constexpr char kVbName[] = "vbmeta";
        out_data.assign(kVbName, kVbName + sizeof(kVbName));
        return true;
    }
    if (norm_path == "/proc/device-tree/firmware/android/vbmeta/status") {
        static constexpr char kVbStatus[] = "okay";
        out_data.assign(kVbStatus, kVbStatus + sizeof(kVbStatus));
        return true;
    }
    if (norm_path == "/proc/sys/kernel/random/boot_id") {
        const std::string bid = "68617365-6562-4000-8000-616e64726f69\n";
        out_data.assign(bid.begin(), bid.end());
        return true;
    }
    if (norm_path == "/proc/sys/kernel/osrelease") {
        const std::string rel = "5.10.209-haseeb\n";
        out_data.assign(rel.begin(), rel.end());
        return true;
    }
    if (norm_path == "/proc/sys/kernel/hostname") {
        const std::string hn = "haseeb-android\n";
        out_data.assign(hn.begin(), hn.end());
        return true;
    }
    if (norm_path == "/proc/sys/kernel/domainname") {
        const std::string dn = "localdomain\n";
        out_data.assign(dn.begin(), dn.end());
        return true;
    }

    // 1b. /sys/fs/selinux/*, /sys/block/*, and /sys/devices/system/cpu/*
    if (norm_path == "/sys/fs/selinux") {
        out_is_dir = true;
        out_children = {"enforce", "mls", "policyvers", "status", "null", "load",
                        "policy", "disable", "checkreqprot", "deny_unknown", "reject_unknown",
                        "commit_pending_bools", "access", "create", "context",
                        "booleans", "class", "initial_contexts"};
        return true;
    }
    if (norm_path == "/sys/fs/selinux/booleans" || norm_path == "/sys/fs/selinux/class") {
        out_is_dir = true;
        return true;
    }
    if (norm_path == "/sys/fs/selinux/initial_contexts") {
        out_is_dir = true;
        out_children = {"kernel", "file"};
        return true;
    }
    if (norm_path == "/sys/fs/selinux/initial_contexts/kernel") {
        static constexpr char kCtx[] = "u:r:kernel:s0";
        out_data.assign(kCtx, kCtx + sizeof(kCtx));
        return true;
    }
    if (norm_path == "/sys/fs/selinux/initial_contexts/file") {
        static constexpr char kCtx[] = "u:object_r:unlabeled:s0";
        out_data.assign(kCtx, kCtx + sizeof(kCtx));
        return true;
    }
    if (norm_path == "/sys/fs/selinux/enforce" || norm_path == "/sys/fs/selinux/disable" ||
        norm_path == "/sys/fs/selinux/checkreqprot" || norm_path == "/sys/fs/selinux/deny_unknown" ||
        norm_path == "/sys/fs/selinux/reject_unknown" ||
        norm_path == "/sys/fs/selinux/commit_pending_bools") {
        out_data = {'0'};
        return true;
    }
    if (norm_path == "/sys/fs/selinux/mls") {
        out_data = {'1'};
        return true;
    }
    if (norm_path == "/sys/fs/selinux/policyvers") {
        out_data = {'3', '3'};
        return true;
    }
    if (norm_path == "/sys/fs/selinux/status") {
        out_data.assign(4096u, 0u); // version=1, enforcing=0, policyload=0, deny_unknown=0
        out_data[0] = 1u;
        return true;
    }
    if (norm_path == "/sys/fs/selinux/null" || norm_path == "/sys/fs/selinux/load" ||
        norm_path == "/sys/fs/selinux/policy" || norm_path == "/sys/fs/selinux/access" ||
        norm_path == "/sys/fs/selinux/create" || norm_path == "/sys/fs/selinux/context") {
        return true;
    }
    struct BlockPartInfo { uint32_t minor; const char* partname; };
    static constexpr BlockPartInfo kBlockParts[] = {
        {1u, "system"}, {2u, "vendor"}, {3u, "product"}, {4u, "system_ext"}, {5u, "odm"},
        {6u, "userdata"}, {7u, "cache"}, {8u, "metadata"}, {9u, "vbmeta"}, {10u, "boot"},
    };
    auto resolve_block_sysfs = [&](const std::string& sub) -> bool {
        // sub is relative to .../block (e.g. "", "/vda", "/vda/uevent", "/vda/vda1", "/vda/vda1/uevent")
        if (sub.empty()) {
            out_is_dir = true;
            out_children = {"vda"};
            return true;
        }
        if (sub == "/vda") {
            out_is_dir = true;
            out_children = {"dev", "size", "uevent"};
            for (const auto& p : kBlockParts) {
                out_children.push_back("vda" + std::to_string(p.minor));
            }
            return true;
        }
        if (sub == "/vda/dev") {
            const std::string v = "254:0\n";
            out_data.assign(v.begin(), v.end());
            return true;
        }
        if (sub == "/vda/size") {
            const std::string v = "4194304\n";
            out_data.assign(v.begin(), v.end());
            return true;
        }
        if (sub == "/vda/uevent") {
            const std::string v = "MAJOR=254\nMINOR=0\nDEVNAME=vda\nDEVTYPE=disk\n";
            out_data.assign(v.begin(), v.end());
            return true;
        }
        if (sub.rfind("/vda/vda", 0) == 0) {
            const std::string rest = sub.substr(8);
            const size_t sl = rest.find('/');
            const std::string num_s = (sl == std::string::npos) ? rest : rest.substr(0, sl);
            const std::string tail = (sl == std::string::npos) ? "" : rest.substr(sl);
            uint32_t minor = 0u;
            const char* partname = nullptr;
            for (const auto& p : kBlockParts) {
                if (std::to_string(p.minor) == num_s) {
                    minor = p.minor;
                    partname = p.partname;
                    break;
                }
            }
            if (!partname) return false;
            if (tail.empty()) {
                out_is_dir = true;
                out_children = {"dev", "size", "partition", "uevent"};
                return true;
            }
            if (tail == "/dev") {
                const std::string v = "254:" + std::to_string(minor) + "\n";
                out_data.assign(v.begin(), v.end());
                return true;
            }
            if (tail == "/size") {
                const std::string v = "1048576\n";
                out_data.assign(v.begin(), v.end());
                return true;
            }
            if (tail == "/partition") {
                const std::string v = std::to_string(minor) + "\n";
                out_data.assign(v.begin(), v.end());
                return true;
            }
            if (tail == "/uevent") {
                std::ostringstream oss;
                oss << "MAJOR=254\nMINOR=" << minor << "\nDEVNAME=vda" << minor
                    << "\nDEVTYPE=partition\nPARTN=" << minor << "\nPARTNAME=" << partname << "\n";
                const std::string v = oss.str();
                out_data.assign(v.begin(), v.end());
                return true;
            }
        }
        return false;
    };

    if (norm_path == "/sys/block" || norm_path.rfind("/sys/block/", 0) == 0) {
        if (resolve_block_sysfs(norm_path.substr(10))) return true;
    }
    if (norm_path == "/sys/devices") {
        out_is_dir = true;
        out_children = {"platform", "system"};
        return true;
    }
    if (norm_path == "/sys/devices/platform") {
        out_is_dir = true;
        out_children = {"virtio-mmio.0"};
        return true;
    }
    if (norm_path == "/sys/devices/platform/virtio-mmio.0") {
        out_is_dir = true;
        out_children = {"block", "uevent"};
        return true;
    }
    if (norm_path == "/sys/devices/platform/virtio-mmio.0/uevent") {
        const std::string v = "DRIVER=virtio-mmio\nMODALIAS=virtio:virtio-mmio\n";
        out_data.assign(v.begin(), v.end());
        return true;
    }
    if (norm_path == "/sys/devices/platform/virtio-mmio.0/block" ||
        norm_path.rfind("/sys/devices/platform/virtio-mmio.0/block/", 0) == 0) {
        if (resolve_block_sysfs(norm_path.substr(40))) return true;
    }
    if (norm_path == "/sys/devices/system") {
        out_is_dir = true;
        out_children = {"cpu"};
        return true;
    }
    if (norm_path == "/sys/devices/system/cpu") {
        out_is_dir = true;
        out_children = {"online", "possible", "present"};
        return true;
    }
    if (norm_path == "/sys/devices/system/cpu/online" ||
        norm_path == "/sys/devices/system/cpu/possible" ||
        norm_path == "/sys/devices/system/cpu/present") {
        const std::string cpus = "0-3\n";
        out_data.assign(cpus.begin(), cpus.end());
        return true;
    }
    if (norm_path == "/sys/class") {
        out_is_dir = true;
        out_children = {"block", "power_supply", "thermal", "sensors"};
        return true;
    }
    if (norm_path == "/sys/class/block") {
        out_is_dir = true;
        out_children = {"vda"};
        for (const auto& p : kBlockParts) {
            out_children.push_back("vda" + std::to_string(p.minor));
        }
        return true;
    }
    if (norm_path == "/sys/class/power_supply") {
        out_is_dir = true;
        out_children = {"battery", "usb"};
        return true;
    }
    if (norm_path == "/sys/class/power_supply/battery") {
        out_is_dir = true;
        out_children = {"capacity", "status", "health", "temp", "voltage_now", "current_now", "present"};
        return true;
    }
    if (norm_path == "/sys/class/power_supply/usb") {
        out_is_dir = true;
        out_children = {"online"};
        return true;
    }
    if (norm_path == "/sys/class/thermal") {
        out_is_dir = true;
        out_children = {"thermal_zone0"};
        return true;
    }
    if (norm_path == "/sys/class/thermal/thermal_zone0") {
        out_is_dir = true;
        out_children = {"temp", "type"};
        return true;
    }
    if (norm_path == "/sys/class/sensors") {
        out_is_dir = true;
        out_children = {"accel", "gyro", "mag", "light", "proximity"};
        return true;
    }
    if (norm_path == "/sys/dev") {
        out_is_dir = true;
        out_children = {"block"};
        return true;
    }
    if (norm_path == "/sys/dev/block") {
        out_is_dir = true;
        out_children = {"254:0"};
        for (const auto& p : kBlockParts) {
            out_children.push_back("254:" + std::to_string(p.minor));
        }
        return true;
    }
    if (norm_path == "/sys/dev/block/254:0") {
        return resolve_block_sysfs("/vda");
    }
    if (norm_path.rfind("/sys/dev/block/254:0/", 0) == 0) {
        return resolve_block_sysfs("/vda" + norm_path.substr(20));
    }
    if (norm_path.rfind("/sys/dev/block/254:", 0) == 0) {
        const std::string rest = norm_path.substr(19);
        const size_t sl = rest.find('/');
        const std::string min_s = (sl == std::string::npos) ? rest : rest.substr(0, sl);
        const std::string tail = (sl == std::string::npos) ? "" : rest.substr(sl);
        return resolve_block_sysfs("/vda/vda" + min_s + tail);
    }

    // 2. Virtual sysfs battery/thermal/sensor nodes
    if (hw != nullptr) {
        std::string sysfs_val;
        if (hw->ReadVirtualSysfs(norm_path, sysfs_val)) {
            out_data.assign(sysfs_val.begin(), sysfs_val.end());
            return true;
        }
    }

    // 3. Bionic property directory & serialized build.prop view
    if (prop_mgr != nullptr) {
        if (norm_path == "/dev/__properties__") {
            out_is_dir = true;
            return ListHostDirectory(prop_mgr->PropertiesDir(), out_children);
        }
        if (norm_path.rfind("/dev/__properties__/", 0) == 0) {
            const std::string tail = norm_path.substr(std::strlen("/dev/__properties__/"));
            if (tail.find("..") == std::string::npos && !prop_mgr->PropertiesDir().empty()) {
                return ReadHostFileBytes(prop_mgr->PropertiesDir() + "/" + tail, out_data);
            }
        }
        if (norm_path == "/system/etc/build.prop") {
            std::ostringstream oss;
            for (const auto& kv : prop_mgr->ListAll()) {
                oss << kv.first << "=" << kv.second << "\n";
            }
            const std::string s = oss.str();
            out_data.assign(s.begin(), s.end());
            return true;
        }
    }

    // 4. Device nodes & directories
    if (norm_path == "/dev/socket") {
        out_is_dir = true;
        out_children = {"property_service", "logdw", "logd", "zygote"};
        return true;
    }
    if (norm_path == "/dev/dma_heap") {
        out_is_dir = true;
        out_children = {"system"};
        return true;
    }
    if (norm_path == "/dev/block") {
        out_is_dir = true;
        out_children = {"vda", "vda1", "vda2", "vda3", "vda4", "vda5",
                        "vda6", "vda7", "vda8", "vda9", "vda10", "by-name"};
        return true;
    }
    if (norm_path == "/dev/block/by-name") {
        out_is_dir = true;
        out_children = {"system", "vendor", "product", "system_ext", "odm",
                        "userdata", "cache", "metadata", "vbmeta", "boot"};
        return true;
    }
    if (norm_path == "/dev/block/vda" ||
        (norm_path.rfind("/dev/block/vda", 0) == 0 && norm_path.size() <= 16u) ||
        norm_path == "/dev/block/by-name/system" ||
        norm_path == "/dev/block/by-name/vendor" ||
        norm_path == "/dev/block/by-name/product" ||
        norm_path == "/dev/block/by-name/system_ext" ||
        norm_path == "/dev/block/by-name/odm" ||
        norm_path == "/dev/block/by-name/userdata" ||
        norm_path == "/dev/block/by-name/cache" ||
        norm_path == "/dev/block/by-name/metadata" ||
        norm_path == "/dev/block/by-name/vbmeta" ||
        norm_path == "/dev/block/by-name/boot" ||
        norm_path == "/dev/haseeb_sensors" || norm_path == "/dev/video0" ||
        norm_path == "/dev/haseeb_gles" || norm_path == "/dev/magisk_su" ||
        norm_path == "/dev/snd/pcmC0D0p" || norm_path == "/dev/snd/pcmC0D0c" ||
        norm_path == "/dev/binder" || norm_path == "/dev/hwbinder" ||
        norm_path == "/dev/vndbinder" || norm_path == "/dev/ashmem" ||
        norm_path == "/dev/ion" || norm_path == "/dev/dma_heap/system" ||
        norm_path == "/dev/kmsg" || norm_path == "/dev/pmsg0" ||
        norm_path == "/dev/tty" || norm_path == "/dev/ptmx") {
        return true;
    }

    // 5. App-private host directory mapped to /storage/emulated/0, /sdcard, /data/media/0
    std::string host_path, rel;
    if (MapGuestStoragePath(host_storage_root, norm_path, host_path, rel)) {
        EnsureDirectoryTree(host_storage_root);
        struct stat st{};
        if (::stat(host_path.c_str(), &st) != 0) return false;
        if (S_ISDIR(st.st_mode)) {
            out_is_dir = true;
            return ListHostDirectory(host_path, out_children);
        }
        return ReadHostFileBytes(host_path, out_data);
    }

    return false;
}

int64_t GuestVfsBridge::HandleSpecialIoctl(LinuxGuestSupervisor::OpenFile& of,
                                           uint64_t req,
                                           uint64_t arg,
                                           PhoneHardwareHub* hw,
                                           SoftGlesContext* gles,
                                           VirtioGpuDevice* gpu,
                                           uint32_t& uid,
                                           uint32_t& gid,
                                           const std::string& caller,
                                           const ReadUserFn& read_user,
                                           const WriteUserFn& write_user) {
    const uint32_t req32 = static_cast<uint32_t>(req & 0xFFFFFFFFULL);

    if (of.is_sensors && hw != nullptr) {
        if (req32 == 0x485301u) { // HASEEB_SENSOR_GET_ALL (6 * SensorSample)
            const auto samples = hw->SampleAllSensors();
            return write_user(arg, samples.data(),
                              samples.size() * sizeof(PhoneHardwareHub::SensorSample))
                       ? static_cast<int64_t>(samples.size())
                       : -14;
        }
        if (req32 == 0x485302u) { // HASEEB_BATTERY_GET_INFO
            const auto bat = hw->GetBatteryState();
            return write_user(arg, &bat, sizeof(bat)) ? 0 : -14;
        }
        if (req32 >= 0x485310u && req32 <= 0x48531Fu) { // HASEEB_SENSOR_GET_ONE + type
            const uint32_t type = req32 - 0x485310u;
            const auto s = hw->SampleSensor(type);
            return write_user(arg, &s, sizeof(s)) ? 0 : -14;
        }
        return -22;
    }

    if (of.is_camera && hw != nullptr) {
        if (req32 == 0x80685600u) { // VIDIOC_QUERYCAP (104 bytes)
            struct V4l2Cap {
                char driver[16];
                char card[32];
                char bus_info[32];
                uint32_t version;
                uint32_t capabilities;
                uint32_t device_caps;
                uint32_t reserved[3];
            } cap{};
            std::snprintf(cap.driver, sizeof(cap.driver), "haseeb-cam");
            std::snprintf(cap.card, sizeof(cap.card), "Haseeb Virtual Camera");
            std::snprintf(cap.bus_info, sizeof(cap.bus_info), "platform:haseeb-v4l2");
            cap.version = 0x050A00u;
            cap.capabilities = 0x85000001u; // VIDEO_CAPTURE | READWRITE | DEVICE_CAPS
            cap.device_caps = 0x05000001u;
            return write_user(arg, &cap, sizeof(cap)) ? 0 : -14;
        }
        if (req32 == 0xC0D05604u || req32 == 0xC0D05605u) { // VIDIOC_G_FMT / VIDIOC_S_FMT
            // Simplified arm64 v4l2_format (208 bytes): type@0=1, fmt.pix.{width@8, height@12, pixfmt@16, bytesperline@28, sizeimage@32}
            uint8_t fmt[208]{};
            if (req32 == 0xC0D05605u) {
                if (!read_user(arg, fmt, sizeof(fmt))) return -14;
                uint32_t w = 640u, h = 480u, pf = PhoneHardwareHub::kV4l2PixFmtNv21;
                std::memcpy(&w, fmt + 8u, 4u);
                std::memcpy(&h, fmt + 12u, 4u);
                std::memcpy(&pf, fmt + 16u, 4u);
                hw->SetCameraFormat(w, h, pf);
            }
            const auto cf = hw->GetCameraFormat();
            const uint32_t type = 1u; // V4L2_BUF_TYPE_VIDEO_CAPTURE
            std::memcpy(fmt + 0u, &type, 4u);
            std::memcpy(fmt + 8u, &cf.width, 4u);
            std::memcpy(fmt + 12u, &cf.height, 4u);
            std::memcpy(fmt + 16u, &cf.pixelformat, 4u);
            std::memcpy(fmt + 28u, &cf.bytesperline, 4u);
            std::memcpy(fmt + 32u, &cf.sizeimage, 4u);
            return write_user(arg, fmt, sizeof(fmt)) ? 0 : -14;
        }
        if (req32 == 0x40045612u) { // VIDIOC_STREAMON
            hw->SetCameraStreaming(true);
            return 0;
        }
        if (req32 == 0x40045613u) { // VIDIOC_STREAMOFF
            hw->SetCameraStreaming(false);
            return 0;
        }
        return -22;
    }

    if (of.is_magisk_su && hw != nullptr) {
        if (req32 == 0x4D4701u) { // HASEEB_SU_REQUEST
            bool granted = false;
            hw->RecordSuRequest(uid, caller, granted);
            if (!granted) return -1; // -EPERM
            uid = 0u;
            gid = 0u;
            return 0;
        }
        return -22;
    }

    if (of.is_gles && gles != nullptr) {
        if (req32 == 0x484701u) { // HASEEB_GLES_EXECUTE { uint64_t ptr; uint64_t size; }
            uint64_t desc[2]{};
            if (!read_user(arg, desc, sizeof(desc))) return -14;
            if (desc[1] == 0ULL || desc[1] > 4ULL * 1024ULL * 1024ULL) return -22;
            std::vector<uint8_t> pkt(static_cast<size_t>(desc[1]));
            if (!read_user(desc[0], pkt.data(), pkt.size())) return -14;
            return gles->ExecuteCommandStream(pkt.data(), pkt.size(), gpu) ? 0 : -22;
        }
        if (req32 == 0x484702u) { // HASEEB_GLES_GET_RENDERER (copies <=64B string)
            const char* r = gles->GlGetString(SoftGlesContext::kGlRenderer);
            const size_t n = std::min<size_t>(63u, std::strlen(r));
            std::vector<char> buf(64u, 0);
            std::memcpy(buf.data(), r, n);
            return write_user(arg, buf.data(), buf.size()) ? 0 : -14;
        }
        if (req32 == 0x484703u) { // HASEEB_GLES_SWAP
            return gles->SwapBuffers(gpu) ? 0 : -5;
        }
        return -22;
    }

    return -22;
}

int64_t GuestVfsBridge::BuildGetDents64(LinuxGuestSupervisor::OpenFile& of,
                                        uint64_t dirp_va,
                                        size_t count,
                                        const WriteUserFn& write_user) {
    if (!of.is_dir) return -20; // -ENOTDIR
    std::vector<uint8_t> out;
    while (of.dir_cursor < of.dir_children.size()) {
        const std::string& name = of.dir_children[of.dir_cursor];
        const size_t rec_len = (19u + name.size() + 1u + 7u) & ~size_t(7u);
        if (out.size() + rec_len > count) break;
        const size_t start = out.size();
        out.resize(start + rec_len, 0u);
        const uint64_t d_ino = static_cast<uint64_t>(of.dir_cursor + 2u);
        const int64_t d_off = static_cast<int64_t>(of.dir_cursor + 1u);
        const uint16_t d_reclen = static_cast<uint16_t>(rec_len);
        std::memcpy(out.data() + start + 0u, &d_ino, 8u);
        std::memcpy(out.data() + start + 8u, &d_off, 8u);
        std::memcpy(out.data() + start + 16u, &d_reclen, 2u);
        const uint8_t d_type = (of.dir_cursor < of.dir_types.size()) ? of.dir_types[of.dir_cursor] : 0u;
        out[start + 18u] = d_type;
        std::memcpy(out.data() + start + 19u, name.data(), name.size());
        out[start + 19u + name.size()] = 0u;
        ++of.dir_cursor;
    }
    if (!out.empty() && !write_user(dirp_va, out.data(), out.size())) {
        return -14;
    }
    return static_cast<int64_t>(out.size());
}

} // namespace haseeb::vm
