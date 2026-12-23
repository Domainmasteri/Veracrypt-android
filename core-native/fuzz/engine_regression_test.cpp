// Include the production engine until its internal readers are split into
// separate translation units. JNI methods compile but are not invoked here.
#include "../src/main/cpp/veracrypt_jni.cpp"

#include <iostream>

namespace {
bool check(bool condition, const char* message) {
    if (!condition) std::cerr << message << '\n';
    return condition;
}

// These public fixture keys and geometry come from generate_test_container.py.
// Header/password interoperability is deliberately not inferred from this setup.
VCSession fixture_session(int fd, uint8_t firstKeyByte) {
    struct stat st{};
    if (fstat(fd, &st) != 0) return {};
    VCSession state{};
    state.valid = true;
    state.fd = fd;
    state.device = st.st_dev;
    state.inode = st.st_ino;
    state.fileSize = (uint64_t)st.st_size;
    state.dataOffset = 512u;
    state.encryptedAreaSize = state.fileSize - state.dataOffset;
    state.sectorSize = 512u;
    for (unsigned int i = 0; i < 32; ++i) {
        state.masterKey1[i] = (uint8_t)(firstKeyByte + i);
        state.masterKey2[i] = (uint8_t)(firstKeyByte + 32u + i);
    }
    return state;
}

bool test_gallery(const std::string& assets) {
    ScopedFd fd(open((assets + "/gallery_test.vc").c_str(), O_RDONLY));
    if (!check(fd.get() >= 0, "open gallery fixture")) return false;
    ScopedSessionContext context(fixture_session(fd.get(), 0u));
    ExFatInfo info{};
    if (!check(exfat_read_bpb(fd.get(), &info) &&
               exfat_validate_root_metadata(fd.get(), &info, true),
               "gallery metadata validation")) return false;
    for (const char* name : {"Blue.PNG", "Red.png", "Wrong.jpg"}) {
        DirEntry file{};
        const std::string path = std::string("/NESTED/") + name;
        if (!check(exfat_find_file(fd.get(), info, path.c_str(), file) &&
                   !file.isDir && file.name == name, "gallery file lookup")) return false;
        std::array<uint8_t, 512> bytes{};
        const auto count = exfat_read_file_data(fd.get(), info, file, 0u,
                                                bytes.data(), bytes.size());
        if (!check(count >= 8 && (uint64_t)count == file.sizeBytes,
                   "gallery stream length")) return false;
        if (file.name == "Wrong.jpg") {
            if (!check(count == 12 && memcmp(bytes.data(), "not an image", 12) == 0,
                       "gallery invalid image")) return false;
        } else if (!check(memcmp(bytes.data(), "\x89PNG\r\n\x1a\n", 8) == 0,
                          "gallery PNG signature")) return false;
    }
    return true;
}

bool test_exfat(const std::string& assets) {
    ScopedFd fd(open((assets + "/exfat_test.vc").c_str(), O_RDONLY));
    if (!check(fd.get() >= 0, "open exFAT fixture")) return false;
    ScopedSessionContext context(fixture_session(fd.get(), 128u));
    ExFatInfo info{};
    if (!check(exfat_read_bpb(fd.get(), &info) &&
               exfat_validate_root_metadata(fd.get(), &info, true),
               "exFAT metadata validation")) return false;
    DirEntry file{};
    if (!check(exfat_find_file(fd.get(), info, "/NESTED/fragmented.bin", file),
               "exFAT nested lookup")) return false;
    std::array<uint8_t, 100> output{};
    if (!check(exfat_read_file_data(fd.get(), info, file, 490u,
                                   output.data(), output.size()) == 100,
               "exFAT fragmented cross-cluster read")) return false;
    for (std::size_t i = 0; i < output.size(); ++i) {
        if (!check(output[i] == (uint8_t)((i + 490u) * 29u + 11u),
                   "exFAT decrypted payload mismatch")) return false;
    }
    const uint64_t originalSize = g_session.encryptedAreaSize;
    g_session.encryptedAreaSize =
        (exfat_cluster_to_sector(info, file.firstCluster) + 1u) * 512u;
    if (!check(exfat_read_file_data(fd.get(), info, file, 490u,
                                   output.data(), output.size()) == -1,
               "exFAT sector failure returned a successful partial read")) return false;
    g_session.encryptedAreaSize = originalSize;
    auto truncated = file;
    truncated.sizeBytes = truncated.validDataLength = 2048u;
    if (!check(exfat_read_file_data(fd.get(), info, truncated, 1100u,
                                   output.data(), output.size()) == -1,
               "exFAT premature chain end reported clean EOF")) return false;
    if (!check(file.validDataLength == 700u, "exFAT initialized length lost during lookup"))
        return false;
    // Disk contents deliberately remain nonzero beyond the initialized prefix.
    // Exercise reads crossing its boundary, wholly beyond it, and at logical EOF.
    file.validDataLength = 513u;
    output.fill(0xAAu);
    if (!check(exfat_read_file_data(fd.get(), info, file, 490u,
                                   output.data(), output.size()) == 100,
               "exFAT partial-initialization read length")) return false;
    for (std::size_t i = 0; i < output.size(); ++i) {
        const uint8_t expected = i < 23u ? (uint8_t)((i + 490u) * 29u + 11u) : 0u;
        if (!check(output[i] == expected, "exFAT leaked uninitialized disk contents"))
            return false;
    }
    output.fill(0xAAu);
    if (!check(exfat_read_file_data(fd.get(), info, file, 650u,
                                   output.data(), output.size()) == 50,
               "exFAT zero tail clipped at EOF")) return false;
    for (std::size_t i = 0; i < output.size(); ++i) {
        if (!check(output[i] == (i < 50u ? 0u : 0xAAu),
                   "exFAT zero tail or output bounds")) return false;
    }
    file.validDataLength = 0u;
    output.fill(0xAAu);
    if (!check(exfat_read_file_data(fd.get(), info, file, 0u,
                                   output.data(), output.size()) == 100 &&
               std::all_of(output.begin(), output.end(), [](uint8_t b) { return b == 0u; }),
               "exFAT entirely uninitialized stream")) return false;
    if (!check(exfat_read_file_data(fd.get(), info, file, 700u,
                                   output.data(), output.size()) == 0,
               "exFAT logical EOF")) return false;
    return true;
}

bool test_fat32(const std::string& assets) {
    ScopedFd fd(open((assets + "/fat32_test.vc").c_str(), O_RDONLY));
    if (!check(fd.get() >= 0, "open FAT32 fixture")) return false;
    ScopedSessionContext context(fixture_session(fd.get(), 0u));
    Fat32Info info{};
    if (!check(fat32_read_bpb(fd.get(), &info), "FAT32 metadata validation")) return false;
    DirEntry file{};
    if (!check(fat32_find_file(fd.get(), info, "/NESTED/hello-long-😀.txt", file),
               "FAT32 nested Unicode lookup")) return false;
    std::array<uint8_t, 120> output{};
    if (!check(fat32_read_file_data(fd.get(), info, file, 480u,
                                   output.data(), output.size()) == 120,
               "FAT32 cross-cluster read")) return false;
    for (std::size_t i = 0; i < output.size(); ++i) {
        if (!check(output[i] == (uint8_t)((i + 480u) * 17u + 3u),
                   "FAT32 decrypted payload mismatch")) return false;
    }
    uint64_t firstSector = 0u;
    if (!fat32_cluster_to_sector(info, file.firstCluster, &firstSector)) return false;
    const uint64_t originalSize = g_session.encryptedAreaSize;
    g_session.encryptedAreaSize = (firstSector + 1u) * 512u;
    if (!check(fat32_read_file_data(fd.get(), info, file, 480u,
                                   output.data(), output.size()) == -1,
               "FAT32 sector failure returned a successful partial read")) return false;
    g_session.encryptedAreaSize = originalSize;
    file.sizeBytes += 512u;
    if (!check(fat32_read_file_data(fd.get(), info, file, 192u * 1024u,
                                   output.data(), output.size()) == -1,
               "FAT32 premature chain end reported clean EOF")) return false;
    return true;
}

bool test_uninitialized_fixture(const std::string& assets) {
    ScopedFd fd(open((assets + "/exfat_uninitialized_test.vc").c_str(), O_RDONLY));
    if (!check(fd.get() >= 0, "open uninitialized exFAT fixture")) return false;
    ScopedSessionContext context(fixture_session(fd.get(), 128u));
    ExFatInfo info{};
    DirEntry file{};
    if (!check(exfat_read_bpb(fd.get(), &info) &&
               exfat_validate_root_metadata(fd.get(), &info, true) &&
               exfat_find_file(fd.get(), info, "/NESTED/fragmented.bin", file) &&
               file.validDataLength == 513u && file.sizeBytes == 700u,
               "on-disk initialized length not preserved")) return false;
    std::array<uint8_t, 700> output{};
    if (!check(exfat_read_file_data(fd.get(), info, file, 0u,
                                   output.data(), output.size()) == 700,
               "uninitialized fixture read")) return false;
    for (std::size_t i = 0; i < output.size(); ++i) {
        const uint8_t expected = i < 513u ? (uint8_t)(i * 29u + 11u) : 0u;
        if (!check(output[i] == expected, "on-disk uninitialized bytes leaked")) return false;
    }
    return true;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    return check(run_crypto_self_tests(), "crypto known-answer tests") &&
           check(run_filesystem_self_tests(), "filesystem self-tests") &&
           test_fat32(argv[1]) && test_exfat(argv[1]) &&
           test_gallery(argv[1]) && test_uninitialized_fixture(argv[1]) ? 0 : 1;
}
