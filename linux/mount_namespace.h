#ifndef CUSTOS_LINUX_MOUNT_NAMESPACE_H_
#define CUSTOS_LINUX_MOUNT_NAMESPACE_H_

#include <optional>
#include <string_view>

namespace custos {
inline std::optional<std::string_view> MountNamespace(const char* supplied) {
  // Older launchers omit the namespace. Never fall back on malformed input.
  std::string_view value = supplied ? supplied : "aven-crypto";
  constexpr std::string_view letters = "abcdefghijklmnopqrstuvwxyz";
  if (value.empty() || value.size() > 32 ||
      letters.find(value.front()) == std::string_view::npos ||
      value.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-") !=
          std::string_view::npos)
    return std::nullopt;
  return value;
}
}  // namespace custos

#endif
