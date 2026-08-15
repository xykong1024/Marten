#pragma once

#include <cstdlib>
#include <filesystem>
#include <string>

#include "zkfedb/setup.hpp"

namespace zkfedb::apps {

inline std::filesystem::path persistent_state_directory() {
    const char* configured = std::getenv("ZKFEDB_STATE_DIR");
    if (configured != nullptr && *configured != '\0') {
        return std::filesystem::path(configured);
    }
    return std::filesystem::current_path() / ".zkfedb-state";
}

inline void configure_persistent_hprime_cache(
    const std::filesystem::path& directory
) {
    configure_hprime_cache(
        (directory / "hprime-cache-v2-shake256.tsv").string());
}

inline PublicParams fixed_public_params(
    const std::filesystem::path& directory,
    const std::string& setup_name
) {
    return load_or_create_public_params(
        (directory / (setup_name + "-rsa-public-v1.txt")).string(),
        RsaGroupSetupConfig{});
}

} // namespace zkfedb::apps
