#include "ManifestAuthentication.hpp"
#include "SnapshotManager.hpp"
#include "TemporaryDirectoryTest.hpp"

#include <openssl/hmac.h>

#include <array>
#include <iomanip>
#include <iterator>
#include <memory>
#include <sstream>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#endif

namespace fs = std::filesystem;

namespace {

constexpr char header[] = "file-integrity-checker-manifest-v2\n";
constexpr char label[] = "hmac-sha256\t";
constexpr char digest[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

std::string readBytes(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("could not read test file");
    }
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

class AuthenticatedManifestTest : public TemporaryDirectoryTest {
protected:
    void SetUp() override
    {
        TemporaryDirectoryTest::SetUp();
        if (HasFatalFailure()) {
            return;
        }
        root = directory / "source";
        key = directory / "test.key";
        manifest = root / "baseline.manifest";
        ASSERT_TRUE(fs::create_directory(root));
        SnapshotManager::generateKey(key);
    }

    // Compute the expected bytes through a separate OpenSSL interface using an ephemeral key.
    std::string expectedManifest(const std::string& records) const
    {
        const auto prefix = std::string(header) + records + label;
        std::array<unsigned char, 32> secret{};
        std::ifstream input(key, std::ios::binary);
        if (!input.read(reinterpret_cast<char*>(secret.data()), secret.size())) {
            throw std::runtime_error("could not read temporary key");
        }
        std::array<unsigned char, EVP_MAX_MD_SIZE> result{};
        unsigned int size = 0;
        const auto* mac = HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
                               reinterpret_cast<const unsigned char*>(prefix.data()), prefix.size(),
                               result.data(), &size);
        OPENSSL_cleanse(secret.data(), secret.size());
        if (!mac || size != 32) {
            throw std::runtime_error("could not calculate expected tag");
        }
        std::ostringstream hex;
        hex << std::hex << std::setfill('0');
        for (unsigned int index = 0; index < size; ++index) {
            hex << std::setw(2) << static_cast<unsigned int>(result[index]);
        }
        return prefix + hex.str() + "\n";
    }

    SnapshotManager manager;
    fs::path root;
    fs::path key;
    fs::path manifest;
};

TEST_F(AuthenticatedManifestTest, AuthenticatesExactBytesForAnEmptyBaseline)
{
    EXPECT_EQ(manager.createSnapshot(root, manifest, key), 0u);
    EXPECT_EQ(readBytes(manifest), expectedManifest(""));
    EXPECT_TRUE(manager.compareSnapshot(root, manifest, key).empty());
}

TEST_F(AuthenticatedManifestTest, AuthenticatesEscapedPathsAndReportsSameSizeEdits)
{
    const auto file = fs::u8path(u8"source/\u03B1 %.txt");
    writeFile(file, "abc");
    EXPECT_EQ(manager.createSnapshot(root, manifest, key), 1u);
    const auto original = readBytes(manifest);
    EXPECT_EQ(original, expectedManifest(std::string(digest) + "\t%CE%B1 %25.txt\n"));
    const auto unchanged = manager.compareSnapshot(root, manifest, key);
    ASSERT_EQ(unchanged.size(), 1u);
    EXPECT_EQ(unchanged.front().status, SnapshotStatus::Unchanged);
    writeFile(file, "xyz");
    const auto changed = manager.compareSnapshot(root, manifest, key);
    ASSERT_EQ(changed.size(), 1u);
    EXPECT_EQ(changed.front().status, SnapshotStatus::Modified);
    EXPECT_THROW(manager.createSnapshot(root, manifest, key), std::runtime_error);
    EXPECT_EQ(readBytes(manifest), original);
}

TEST_F(AuthenticatedManifestTest, RejectsWrongMissingAndInvalidKeysWithoutFallback)
{
    manager.createSnapshot(root, manifest, key);
    const auto other = directory / "other.key";
    SnapshotManager::generateKey(other);
    EXPECT_THROW(manager.compareSnapshot(root, manifest, other), std::runtime_error);
    EXPECT_THROW(manager.compareSnapshot(root, manifest), std::runtime_error);
    EXPECT_THROW(manager.loadSnapshot(manifest), std::runtime_error);
    EXPECT_THROW(manager.compareSnapshot(root, manifest, directory / "missing.key"), std::runtime_error);
    EXPECT_THROW(manager.compareSnapshot(root, manifest, fs::path{}), std::runtime_error);
    EXPECT_THROW(manager.compareSnapshot(root, manifest, directory), std::runtime_error);
    for (const auto length : {0, 31, 33}) {
        const auto invalid = writeFile("invalid.key", std::string(length, 'x'));
        EXPECT_THROW(manager.compareSnapshot(root, manifest, invalid), std::runtime_error);
        EXPECT_THROW(manager.createSnapshot(root, directory / "new.manifest", invalid), std::runtime_error);
        EXPECT_FALSE(fs::exists(directory / "new.manifest"));
    }
}

TEST_F(AuthenticatedManifestTest, RejectsUnsignedAndAlteredManifests)
{
    writeFile("source/data.txt", "abc");
    manager.createSnapshot(root, manifest, key);
    const auto original = readBytes(manifest);
    const auto trailer = original.find(label);
    ASSERT_NE(trailer, std::string::npos);
    auto changedDigest = original;
    changedDigest[sizeof(header) - 1] = '0';
    auto changedPath = original;
    const auto name = original.find("data.txt");
    ASSERT_NE(name, std::string::npos);
    changedPath[name] = 'b';
    auto changedTag = original;
    changedTag[trailer + sizeof(label) - 1] = changedTag[trailer + sizeof(label) - 1] == '0' ? '1' : '0';
    auto malformedTag = original;
    malformedTag[trailer + sizeof(label) - 1] = 'G';
    const auto recordStart = sizeof(header) - 1;
    const auto unsignedCopy = "file-integrity-checker-manifest-v1\n" +
                              original.substr(recordStart, trailer - recordStart);
    const std::vector<std::string> invalid{
        changedDigest, changedPath, changedTag, malformedTag, unsignedCopy,
        original.substr(0, trailer), original.substr(0, original.size() - 1),
        original.substr(0, original.size() - 2), original + "\n",
        original + original.substr(trailer), original.substr(0, trailer) + "other\t" +
            original.substr(trailer + sizeof(label) - 1)
    };
    for (std::size_t index = 0; index < invalid.size(); ++index) {
        SCOPED_TRACE(index);
        writeFile("source/baseline.manifest", invalid[index]);
        EXPECT_THROW(manager.compareSnapshot(root, manifest, key), std::runtime_error);
    }
    writeFile("source/baseline.manifest", unsignedCopy);
    EXPECT_EQ(manager.loadSnapshot(manifest).size(), 1u);
}

TEST_F(AuthenticatedManifestTest, RejectsInterruptedWritesEvenAtCompleteRecordBoundaries)
{
    writeFile("source/a.txt", "abc");
    writeFile("source/b.txt", "abc");
    ASSERT_EQ(manager.createSnapshot(root, manifest, key), 2u);
    const auto complete = readBytes(manifest);
    const auto firstRecord = complete.find("a.txt\n");
    ASSERT_NE(firstRecord, std::string::npos);
    const auto firstEnd = firstRecord + std::string_view("a.txt\n").size();
    const auto trailer = complete.find(label);
    ASSERT_NE(trailer, std::string::npos);

    // Model the bytes left by an interrupted write without relying on process timing.
    for (const auto length : {sizeof(header) - 1, firstEnd, firstEnd + 1, trailer, trailer + 14}) {
        SCOPED_TRACE(length);
        writeFile("source/baseline.manifest", complete.substr(0, length));
        EXPECT_THROW(manager.compareSnapshot(root, manifest, key), std::runtime_error);
    }

    writeFile("source/baseline.manifest", complete);
    EXPECT_EQ(manager.compareSnapshot(root, manifest, key).size(), 2u);
}

TEST_F(AuthenticatedManifestTest, ChecksAuthenticationBeforeParsingRecords)
{
    const auto record = std::string(digest) + "\t../outside.txt\n";
    auto contents = expectedManifest(record);
    writeFile("source/baseline.manifest", contents);
    // A valid tag reaches path validation. A stale tag must fail before that validation.
    try {
        manager.compareSnapshot(root, manifest, key);
        FAIL() << "Invalid path accepted";
    } catch (const std::runtime_error& error) {
        EXPECT_NE(std::string(error.what()).find("relative file path"), std::string::npos);
    }
    contents[sizeof(header) - 1] = '0';
    writeFile("source/baseline.manifest", contents);
    try {
        manager.compareSnapshot(root, manifest, key);
        FAIL() << "Altered manifest accepted";
    } catch (const std::runtime_error& error) {
        EXPECT_STREQ(error.what(), "manifest authentication failed");
    }
}

TEST_F(AuthenticatedManifestTest, ValidTagsStillRequireSafeUniqueRecords)
{
    const auto record = std::string(digest) + "\tdata.txt\n";
    for (const auto& records : {record + record, std::string(digest) + "\t../outside.txt\n",
                                std::string("invalid\tdata.txt\n")}) {
        writeFile("source/baseline.manifest", expectedManifest(records));
        EXPECT_THROW(manager.compareSnapshot(root, manifest, key), std::runtime_error);
    }
}

TEST_F(AuthenticatedManifestTest, ProtectsKeyAndRefusesToReplaceIt)
{
    EXPECT_EQ(fs::file_size(key), 32u);
    manager.createSnapshot(root, manifest, key);
    EXPECT_THROW(SnapshotManager::generateKey(key), std::runtime_error);
    EXPECT_TRUE(manager.compareSnapshot(root, manifest, key).empty());
#ifdef _WIN32
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    ASSERT_EQ(GetNamedSecurityInfoW(key.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, &acl, nullptr, &raw), ERROR_SUCCESS);
    std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ASSERT_TRUE(GetSecurityDescriptorControl(descriptor.get(), &control, &revision));
    EXPECT_TRUE(control & SE_DACL_PROTECTED);
    ASSERT_NE(acl, nullptr);
    ASSERT_EQ(acl->AceCount, 1u);
    void* entry = nullptr;
    ASSERT_TRUE(GetAce(acl, 0, &entry));
    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
    EXPECT_EQ(ace->Header.AceType, ACCESS_ALLOWED_ACE_TYPE);
    EXPECT_FALSE(ace->Header.AceFlags & INHERITED_ACE);
    BOOL isMember = FALSE;
    ASSERT_TRUE(CheckTokenMembership(nullptr, &ace->SidStart, &isMember));
    EXPECT_TRUE(isMember);
#else
    EXPECT_EQ(fs::status(key).permissions(), fs::perms::owner_read | fs::perms::owner_write);
#endif
}

TEST_F(AuthenticatedManifestTest, RejectsKeysInsideTheTreeAndHardLinkAliases)
{
    const auto inside = root / "inside.key";
    SnapshotManager::generateKey(inside);
    EXPECT_THROW(manager.createSnapshot(root / ".", manifest, inside), std::runtime_error);
    EXPECT_FALSE(fs::exists(manifest));
    fs::remove(inside);
    manager.createSnapshot(root, manifest, key);
    fs::create_hard_link(key, inside);
    EXPECT_THROW(manager.compareSnapshot(root, manifest, key), std::runtime_error);
    EXPECT_THROW(manager.createSnapshot(root, directory / "new.manifest", key), std::runtime_error);
}

TEST_F(AuthenticatedManifestTest, EnforcesTheSizeLimitOnReadAndWrite)
{
    manifest_auth::Key signingKey(root, key);
    const auto trailerSize = sizeof(label) - 1 + 64 + 1;
    std::string bytes(manifest_auth::maximumSize - trailerSize + 1, 'x');
    EXPECT_THROW(signingKey.appendTag(bytes), std::runtime_error);
    bytes.pop_back();
    signingKey.appendTag(bytes);
    EXPECT_EQ(bytes.size(), manifest_auth::maximumSize);
    writeFile("source/baseline.manifest", header);
    fs::resize_file(manifest, manifest_auth::maximumSize + 1);
    EXPECT_THROW(manager.compareSnapshot(root, manifest, key), std::runtime_error);
}

} // namespace
