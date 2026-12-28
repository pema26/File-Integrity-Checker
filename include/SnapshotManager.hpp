#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

struct SnapshotEntry {
    std::filesystem::path relativePath;
    std::string sha256;
};

using Snapshot = std::vector<SnapshotEntry>;

enum class SnapshotStatus { Unchanged, Modified, Deleted, Added, Error };

struct SnapshotChange {
    std::filesystem::path relativePath;
    SnapshotStatus status;
    std::string diagnostic{};
};

class SnapshotManager {
public:
    static void generateKey(const std::filesystem::path& keyFile);
    std::size_t createSnapshot(const std::filesystem::path& root,
                               const std::filesystem::path& manifest,
                               const std::optional<std::filesystem::path>& keyFile = std::nullopt) const;
    Snapshot loadSnapshot(const std::filesystem::path& manifest) const;
    std::vector<SnapshotChange> compareSnapshot(const std::filesystem::path& root,
                                                const std::filesystem::path& manifest,
                                                const std::optional<std::filesystem::path>& keyFile = std::nullopt) const;
};
