#include "ManifestAuthentication.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <memory>
#include <stdexcept>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace manifest_auth {
namespace fs = std::filesystem;
namespace {

void validateKeyPath(const fs::path& path)
{
    if (path.filename().empty()) {
        throw std::runtime_error("a key file path is required");
    }
#ifdef _WIN32
    if (path.relative_path().native().find(L':') != std::wstring::npos) {
        throw std::runtime_error("a key file cannot be an alternate data stream");
    }
#endif
}

#ifdef _WIN32
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;

void writeKey(const fs::path& path, const unsigned char* bytes, DWORD size)
{
    const auto parent = path.has_parent_path() ? path.parent_path() : fs::path(L".");
    const auto rawDirectory = CreateFileW(parent.c_str(), FILE_READ_ATTRIBUTES,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                          nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (rawDirectory == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("could not open the key directory");
    }
    Handle directory(rawDirectory, CloseHandle);
    DWORD flags = 0;
    if (!GetVolumeInformationByHandleW(directory.get(), nullptr, 0, nullptr, nullptr, &flags, nullptr, 0) ||
        !(flags & FILE_PERSISTENT_ACLS)) {
        throw std::runtime_error("key directory must support persistent access controls");
    }

    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        throw std::runtime_error("could not identify the current user");
    }
    Handle token(rawToken, CloseHandle);
    struct {
        TOKEN_USER user;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } identity{};
    DWORD length = 0;
    if (!GetTokenInformation(token.get(), TokenUser, &identity, sizeof(identity), &length)) {
        throw std::runtime_error("could not identify the current user");
    }

    // Set the user-only ACL at creation time, before the file contains any secret bytes.
    struct {
        ACL acl;
        ACCESS_ALLOWED_ACE entry;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } access{};
    SECURITY_DESCRIPTOR descriptor{};
    if (!InitializeAcl(&access.acl, sizeof(access), ACL_REVISION) ||
        !AddAccessAllowedAce(&access.acl, ACL_REVISION, FILE_ALL_ACCESS, identity.user.User.Sid) ||
        !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, &access.acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        throw std::runtime_error("could not restrict key permissions");
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    const auto rawFile = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, 0, &attributes,
                                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (rawFile == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("could not create a new key file");
    }
    Handle file(rawFile, CloseHandle);
    DWORD written = 0;
    if (!WriteFile(file.get(), bytes, size, &written, nullptr) || written != size || !FlushFileBuffers(file.get())) {
        FILE_DISPOSITION_INFO remove{TRUE};
        if (!SetFileInformationByHandle(file.get(), FileDispositionInfo, &remove, sizeof(remove))) {
            throw std::runtime_error("could not write or remove the incomplete key file");
        }
        throw std::runtime_error("could not write the key file");
    }
}

void readKey(const fs::path& path, unsigned char* bytes, DWORD size)
{
    const auto rawFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (rawFile == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("could not open the key file");
    }
    Handle file(rawFile, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file.get()) != FILE_TYPE_DISK || !GetFileInformationByHandle(file.get(), &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nNumberOfLinks != 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != size) {
        throw std::runtime_error("expected a regular 32-byte key file without aliases");
    }
    DWORD count = 0;
    if (!ReadFile(file.get(), bytes, size, &count, nullptr) || count != size) {
        throw std::runtime_error("could not read the key file");
    }
}
#else
void writeKey(const fs::path& path, const unsigned char* bytes, std::size_t size)
{
    const int file = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (file < 0) {
        throw std::runtime_error("could not create a new key file");
    }
    const auto written = write(file, bytes, size);
    if (close(file) != 0 || written != static_cast<ssize_t>(size)) {
        if (unlink(path.c_str()) != 0) {
            throw std::runtime_error("could not write or remove the incomplete key file");
        }
        throw std::runtime_error("could not write the key file");
    }
}

void readKey(const fs::path& path, unsigned char* bytes, std::size_t size)
{
    const int file = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (file < 0) {
        throw std::runtime_error("could not open the key file");
    }
    struct stat info{};
    const bool valid = fstat(file, &info) == 0 && S_ISREG(info.st_mode) && info.st_nlink == 1 &&
                       info.st_size == static_cast<off_t>(size) && info.st_uid == geteuid() &&
                       !(info.st_mode & (S_IRWXG | S_IRWXO));
    const auto count = valid ? read(file, bytes, size) : -1;
    if (close(file) != 0 || count != static_cast<ssize_t>(size)) {
        throw std::runtime_error("expected a private regular 32-byte key file without aliases");
    }
}
#endif

} // namespace

void Key::generate(const fs::path& keyFile)
{
    validateKeyPath(keyFile);
    Key key;
    if (RAND_priv_bytes(key.bytes.data(), static_cast<int>(key.bytes.size())) != 1) {
        throw std::runtime_error("could not generate a key");
    }
    writeKey(keyFile, key.bytes.data(), key.bytes.size());
}

// Delegation ensures the destructor clears the buffer even if reading the key throws.
Key::Key(const fs::path& root, const fs::path& keyFile) : Key()
{
    if (root.empty() || keyFile.empty()) {
        throw std::runtime_error("a scan root and key file are required");
    }
    validateKeyPath(keyFile);
    std::error_code error;
    const auto resolved = fs::canonical(keyFile, error);
    if (error) {
        throw std::runtime_error("could not resolve the key file");
    }
    // Compare filesystem identities so different spellings of the same directory count.
    for (auto parent = resolved.parent_path(); !parent.empty(); parent = parent.parent_path()) {
        if (fs::equivalent(parent, root, error)) {
            throw std::runtime_error("the key file must be outside the scanned directory");
        }
        if (error) {
            throw std::runtime_error("could not check the key location against the scan root");
        }
        if (parent == parent.root_path()) {
            break;
        }
    }
    readKey(keyFile, bytes.data(), bytes.size());
}

Key::~Key()
{
    OPENSSL_cleanse(bytes.data(), bytes.size());
}

} // namespace manifest_auth
