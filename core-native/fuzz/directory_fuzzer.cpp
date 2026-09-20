#include "filesystem_validation.h"

#include <cstddef>
#include <cstdint>
#include <array>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (data == nullptr) return 0;
    for (std::size_t offset = 0u; offset <= size && size - offset >= 32u;
         offset += 32u) {
        vc::FatLfnEntryFields lfn{};
        (void)vc::parse_fat_lfn_entry(data + offset, size - offset, &lfn);
    }

    vc::ExFatFileEntryFields exfat{};
    (void)vc::parse_exfat_file_entry_set(data, size, &exfat);

    // Raw mutations rarely survive the entry-set checksum. Also mutate a valid
    // seed and repair only its checksum so length/name/stream checks are reached.
    std::array<uint8_t, 96u> structured{};
    structured[0] = 0x85u;
    structured[1] = 2u;
    structured[32] = 0xC0u;
    structured[33] = 3u;
    structured[35] = 1u;
    structured[41] = 2u; // ValidDataLength = 512.
    structured[52] = 2u; // FirstCluster = 2.
    structured[57] = 2u; // DataLength = 512.
    structured[64] = 0xC1u;
    structured[66] = 'a';
    for (std::size_t index = 0; index < size; ++index) {
        structured[index % structured.size()] ^= data[index];
    }
    uint16_t checksum = vc::exfat_set_checksum_update(0u, structured.data(), true);
    checksum = vc::exfat_set_checksum_update(checksum, structured.data() + 32u, false);
    checksum = vc::exfat_set_checksum_update(checksum, structured.data() + 64u, false);
    structured[2] = (uint8_t)checksum;
    structured[3] = (uint8_t)(checksum >> 8u);
    (void)vc::parse_exfat_file_entry_set(structured.data(), structured.size(), &exfat);

    const std::size_t unitCount = size / 2u;
    std::vector<char16_t> units;
    units.reserve(unitCount);
    for (std::size_t index = 0u; index < unitCount; ++index) {
        units.push_back((char16_t)((uint16_t)data[index * 2u] |
                                  ((uint16_t)data[index * 2u + 1u] << 8)));
    }
    std::string utf8;
    (void)vc::utf16_to_utf8_strict(units.data(), units.size(), &utf8);
    return 0;
}
