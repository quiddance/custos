#ifndef CUSTOS_WINDOWS_NAMES_H_
#define CUSTOS_WINDOWS_NAMES_H_

#include <string>
#include <string_view>

namespace custos::windows {

// Match these to the packaged provider and controller. Only the host supplies
// these constants. Vault input cannot select an IPC endpoint or a variable.
struct ProviderNames {
  std::wstring volume, receiver, pipe, environment;

  static ProviderNames Legacy() {
    return {L"Aven Private Space", L"Aven Private Storage",
            L"aven_private_storage", L"AVEN_VAULT"};
  }

  bool valid() const {
    constexpr std::wstring_view alnum =
        L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    auto label = [&](std::wstring_view s, size_t limit) {
      return !s.empty() && s.size() <= limit &&
             alnum.find(s.front()) != s.npos &&
             alnum.find(s.back()) != s.npos &&
             s.find_first_not_of(
                 L"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                 L"abcdefghijklmnopqrstuvwxyz0123456789 _-") == s.npos;
    };
    return label(volume, 32) && label(receiver, 64) && !pipe.empty() &&
           pipe.size() <= 64 && pipe.front() >= L'a' && pipe.front() <= L'z' &&
           pipe.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789_") ==
               pipe.npos &&
           !environment.empty() && environment.size() <= 64 &&
           environment.front() >= L'A' && environment.front() <= L'Z' &&
           environment.find_first_not_of(
               L"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == environment.npos;
  }

  std::wstring Receiver(const std::wstring& owner) const {
    return receiver + L" " + owner;
  }

  std::wstring Pipe(const std::wstring& owner) const {
    return L"\\\\.\\pipe\\" + pipe + L"_" + owner;
  }
};
}  // namespace custos::windows
#endif
