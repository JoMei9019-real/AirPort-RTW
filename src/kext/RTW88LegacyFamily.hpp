// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <mach/kmod.h>
#include <mach-o/loader.h>
extern "C" kmod_info_t kmod_info;

static inline bool rtw88SupportedLegacyFamily()
{
    const uint8_t uuid[16] = {0x4c,0x07,0x53,0x8b,0x62,0xeb,0x3d,0x6d,
                              0xae,0xf9,0x93,0xbc,0xdc,0xf4,0x5f,0xab};
    for (auto *ref = kmod_info.reference_list; ref; ref = ref->next) {
        const auto *mod = ref->info;
        if (!mod || strcmp(mod->name, "com.apple.iokit.IO80211FamilyLegacy")) continue;
        const auto *hdr = reinterpret_cast<const mach_header_64 *>(mod->address);
        if (!hdr || mod->size < sizeof(*hdr) || hdr->magic != MH_MAGIC_64 ||
            hdr->sizeofcmds > mod->size - sizeof(*hdr)) return false;
        auto *bytes = reinterpret_cast<const uint8_t *>(hdr + 1);
        size_t left = hdr->sizeofcmds;
        for (unsigned i = 0; i < hdr->ncmds && left >= sizeof(load_command); ++i) {
            const auto *cmd = reinterpret_cast<const load_command *>(bytes);
            if (cmd->cmdsize < sizeof(*cmd) || cmd->cmdsize > left) return false;
            if (cmd->cmd == LC_UUID)
                return cmd->cmdsize == sizeof(uuid_command) &&
                       !memcmp(reinterpret_cast<const uuid_command *>(bytes)->uuid, uuid, sizeof(uuid));
            left -= cmd->cmdsize;
            bytes += cmd->cmdsize;
        }
    }
    return false;
}
