#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <cstddef>

#include <nlohmann/json.hpp>

#include "argon2-gpu-common/argon2-common.h"
#include "argon2-gpu-common/argon2params.h"
#include "argon2-cuda/cudaexception.h"
#include "argon2-cuda/device.h"
#include "argon2-cuda/globalcontext.h"
#include "argon2-cuda/processingunit.h"
#include "argon2-cuda/programcontext.h"

extern "C" {
#include "argon2.h"
}

using json = nlohmann::json;

namespace {

constexpr std::size_t kDigestSize = 32;
constexpr int kDefaultHeartbeatSeconds = 12;

std::atomic_bool g_stop_requested = false;

struct ScopedWinHttpHandle {
  HINTERNET handle = nullptr;

  ScopedWinHttpHandle() = default;
  explicit ScopedWinHttpHandle(HINTERNET value) : handle(value) {}
  ~ScopedWinHttpHandle() {
    if (handle != nullptr) {
      WinHttpCloseHandle(handle);
    }
  }

  ScopedWinHttpHandle(const ScopedWinHttpHandle&) = delete;
  ScopedWinHttpHandle& operator=(const ScopedWinHttpHandle&) = delete;

  ScopedWinHttpHandle(ScopedWinHttpHandle&& other) noexcept : handle(other.handle) {
    other.handle = nullptr;
  }

  ScopedWinHttpHandle& operator=(ScopedWinHttpHandle&& other) noexcept {
    if (this != &other) {
      if (handle != nullptr) {
        WinHttpCloseHandle(handle);
      }
      handle = other.handle;
      other.handle = nullptr;
    }
    return *this;
  }

  HINTERNET get() const { return handle; }
  explicit operator bool() const { return handle != nullptr; }
};

std::wstring Utf8ToWide(const std::string& text) {
  if (text.empty()) {
    return std::wstring();
  }
  const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
  if (size <= 0) {
    throw std::runtime_error("failed to convert UTF-8 to UTF-16");
  }
  std::wstring wide(size, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), size);
  return wide;
}

std::string WideToUtf8(const std::wstring& text) {
  if (text.empty()) {
    return std::string();
  }
  const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  if (size <= 0) {
    throw std::runtime_error("failed to convert UTF-16 to UTF-8");
  }
  std::string utf8(size, '\0');
  WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), size, nullptr, nullptr);
  return utf8;
}

std::string Trim(const std::string& value) {
  std::size_t begin = 0;
  while (begin < value.size() && std::isspace(static_cast<unsigned char>(value[begin])) != 0) {
    ++begin;
  }
  std::size_t end = value.size();
  while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1])) != 0) {
    --end;
  }
  return value.substr(begin, end - begin);
}

std::string ToLower(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
    return static_cast<char>(std::tolower(ch));
  });
  return value;
}

bool StartsWithCaseInsensitive(const std::string& value, const std::string& prefix) {
  if (value.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    const auto lhs = static_cast<unsigned char>(value[i]);
    const auto rhs = static_cast<unsigned char>(prefix[i]);
    if (std::tolower(lhs) != std::tolower(rhs)) {
      return false;
    }
  }
  return true;
}

bool IsUsableProxyCandidate(const std::string& name);

template <typename T>
T JsonNumberOr(const json& object, const char* key, T default_value) {
  const auto it = object.find(key);
  if (it == object.end() || it->is_null()) {
    return default_value;
  }
  if (it->is_number_integer()) {
    return static_cast<T>(it->get<long long>());
  }
  if (it->is_number_unsigned()) {
    return static_cast<T>(it->get<unsigned long long>());
  }
  if (it->is_number_float()) {
    return static_cast<T>(it->get<double>());
  }
  return default_value;
}

std::string JsonStringOr(const json& object, const char* key, const std::string& default_value = std::string()) {
  const auto it = object.find(key);
  if (it == object.end() || it->is_null()) {
    return default_value;
  }
  if (it->is_string()) {
    return it->get<std::string>();
  }
  return default_value;
}

bool JsonBoolOr(const json& object, const char* key, bool default_value) {
  const auto it = object.find(key);
  if (it == object.end() || it->is_null()) {
    return default_value;
  }
  if (it->is_boolean()) {
    return it->get<bool>();
  }
  return default_value;
}

std::string FormatRate(double hashes_per_second) {
  std::ostringstream stream;
  stream << std::fixed << std::setprecision(2) << hashes_per_second;
  return stream.str();
}

std::string BytesToHex(const std::array<std::uint8_t, kDigestSize>& bytes) {
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (const auto byte : bytes) {
    stream << std::setw(2) << static_cast<int>(byte);
  }
  return stream.str();
}

int CountLeadingZeroBits(const std::array<std::uint8_t, kDigestSize>& digest) {
  int bits = 0;
  for (const auto byte : digest) {
    if (byte == 0) {
      bits += 8;
      continue;
    }
    std::uint8_t mask = 0x80;
    while ((byte & mask) == 0) {
      ++bits;
      mask >>= 1;
    }
    break;
  }
  return bits;
}

bool MeetsDifficulty(const std::array<std::uint8_t, kDigestSize>& digest, int difficulty_bits) {
  return CountLeadingZeroBits(digest) >= difficulty_bits;
}

std::string BuildPayloadPrefix(
    const std::string& seed,
    int round_id,
    const std::string& visitor_id,
    int challenge_id,
    const std::string& session_salt) {
  return seed + ":" + std::to_string(round_id) + ":" + visitor_id + ":" +
         std::to_string(challenge_id) + ":" + session_salt + ":";
}

struct UrlParts {
  bool secure = true;
  INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
  std::wstring host;
  std::wstring path_prefix;
};

UrlParts ParseUrl(const std::string& url) {
  UrlParts parts;
  const std::wstring wide = Utf8ToWide(url);

  URL_COMPONENTS components{};
  components.dwStructSize = sizeof(components);
  components.dwSchemeLength = static_cast<DWORD>(-1);
  components.dwHostNameLength = static_cast<DWORD>(-1);
  components.dwUrlPathLength = static_cast<DWORD>(-1);
  components.dwExtraInfoLength = static_cast<DWORD>(-1);

  if (!WinHttpCrackUrl(wide.c_str(), static_cast<DWORD>(wide.size()), 0, &components)) {
    throw std::runtime_error("failed to parse base URL");
  }

  parts.secure = components.nScheme == INTERNET_SCHEME_HTTPS;
  parts.port = components.nPort;
  parts.host.assign(components.lpszHostName, components.dwHostNameLength);

  std::wstring path;
  if (components.lpszUrlPath != nullptr && components.dwUrlPathLength > 0) {
    path.assign(components.lpszUrlPath, components.dwUrlPathLength);
  }
  if (components.lpszExtraInfo != nullptr && components.dwExtraInfoLength > 0) {
    path.append(components.lpszExtraInfo, components.dwExtraInfoLength);
  }
  if (!path.empty() && path.back() == L'/') {
    path.pop_back();
  }
  parts.path_prefix = path;

  return parts;
}

class HttpException : public std::runtime_error {
 public:
  explicit HttpException(const std::string& message) : std::runtime_error(message) {}
};

class JsonException : public std::runtime_error {
 public:
  explicit JsonException(const std::string& message) : std::runtime_error(message) {}
};

std::string LastErrorText(const char* operation) {
  return std::string(operation) + " failed, GetLastError=" + std::to_string(GetLastError());
}

class ApiClient {
 public:
  explicit ApiClient(std::string base_url)
      : url_(ParseUrl(base_url)),
        session_(nullptr),
        connection_(nullptr) {
    ReinitializeTransport();
  }

  json GetStatus() {
    return RequestJson(L"GET", "/mining-api/status", std::nullopt);
  }

  json GetHistory() {
    return RequestJson(L"GET", "/mining-api/history", std::nullopt);
  }

  json GetChallenge() {
    return RequestJson(L"POST", "/mining-api/challenge", std::nullopt);
  }

  json SendHeartbeat(int challenge_id, int round_id) {
    json body = {
        {"challenge_id", challenge_id},
        {"round_id", round_id},
    };
    return RequestJson(L"POST", "/mining-api/heartbeat", body.dump());
  }

  json SubmitSolution(
      int challenge_id,
      int round_id,
      std::uint64_t nonce,
      const std::string& digest_hex,
      const std::string& preference) {
    json body = {
        {"challenge_id", challenge_id},
        {"round_id", round_id},
        {"nonce", std::to_string(nonce)},
        {"digest", digest_hex},
        {"preference", preference},
    };
    return RequestJson(L"POST", "/mining-api/submit", body.dump());
  }

  void ResetSession() {
    std::scoped_lock lock(mutex_);
    cookies_.clear();
    ReinitializeTransportLocked();
  }

 private:
  struct Response {
    DWORD status_code = 0;
    std::wstring raw_headers;
    std::string body;
  };

  void ReinitializeTransport() {
    std::scoped_lock lock(mutex_);
    ReinitializeTransportLocked();
  }

  void ReinitializeTransportLocked() {
    connection_ = ScopedWinHttpHandle(nullptr);
    session_ = ScopedWinHttpHandle(
        WinHttpOpen(Utf8ToWide("study_cuda_miner/0.1").c_str(),
                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                    WINHTTP_NO_PROXY_NAME,
                    WINHTTP_NO_PROXY_BYPASS,
                    0));
    if (!session_) {
      throw HttpException("WinHttpOpen failed");
    }

    DWORD disable_features = WINHTTP_DISABLE_COOKIES;
    WinHttpSetOption(
        session_.get(),
        WINHTTP_OPTION_DISABLE_FEATURE,
        &disable_features,
        sizeof(disable_features));
    WinHttpSetTimeouts(session_.get(), 5000, 5000, 15000, 15000);

    connection_ = ScopedWinHttpHandle(
        WinHttpConnect(session_.get(), url_.host.c_str(), url_.port, 0));
    if (!connection_) {
      throw HttpException("WinHttpConnect failed");
    }
  }

  Response RequestRaw(
      const wchar_t* method,
      const std::string& endpoint,
      const std::optional<std::string>& body) {
    std::scoped_lock lock(mutex_);

    std::wstring path = url_.path_prefix;
    path += Utf8ToWide(endpoint);

    const DWORD flags = url_.secure ? WINHTTP_FLAG_SECURE : 0;
    ScopedWinHttpHandle request(
        WinHttpOpenRequest(connection_.get(),
                           method,
                           path.c_str(),
                           nullptr,
                           WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES,
                           flags));
    if (!request) {
      throw HttpException(LastErrorText("WinHttpOpenRequest"));
    }

    std::wstring headers = L"Accept: application/json\r\nAccept-Encoding: identity\r\n";
    const std::string cookie_header = BuildCookieHeader();
    if (!cookie_header.empty()) {
      headers += L"Cookie: " + Utf8ToWide(cookie_header) + L"\r\n";
    }
    if (body.has_value()) {
      headers += L"Content-Type: application/json\r\n";
    }

    if (!WinHttpAddRequestHeaders(
            request.get(),
            headers.c_str(),
            static_cast<DWORD>(-1),
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE)) {
      throw HttpException(LastErrorText("WinHttpAddRequestHeaders"));
    }

    LPVOID request_body = WINHTTP_NO_REQUEST_DATA;
    DWORD request_body_size = 0;
    if (body.has_value() && !body->empty()) {
      request_body = const_cast<char*>(body->data());
      request_body_size = static_cast<DWORD>(body->size());
    }

    if (!WinHttpSendRequest(
            request.get(),
            WINHTTP_NO_ADDITIONAL_HEADERS,
            0,
            request_body,
            request_body_size,
            request_body_size,
            0)) {
      throw HttpException(LastErrorText("WinHttpSendRequest"));
    }

    if (!WinHttpReceiveResponse(request.get(), nullptr)) {
      throw HttpException(LastErrorText("WinHttpReceiveResponse"));
    }

    Response response;
    response.status_code = QueryStatusCode(request.get());
    response.raw_headers = QueryRawHeaders(request.get());
    UpdateCookies(response.raw_headers);
    response.body = ReadBody(request.get());

    return response;
  }

  json RequestJson(
      const wchar_t* method,
      const std::string& endpoint,
      const std::optional<std::string>& body) {
    const Response response = RequestRaw(method, endpoint, body);

    json parsed = json::object();
    if (!response.body.empty()) {
      try {
        parsed = json::parse(response.body);
      } catch (const std::exception& error) {
        throw JsonException(std::string("failed to parse JSON response: ") + error.what() +
                            " body=" + response.body);
      }
    }

    if (response.status_code >= 400) {
      throw HttpException("HTTP " + std::to_string(response.status_code) + " for " + endpoint +
                          " body=" + response.body);
    }

    return parsed;
  }

  static DWORD QueryStatusCode(HINTERNET request) {
    DWORD status_code = 0;
    DWORD size = sizeof(status_code);
    if (!WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &size,
            WINHTTP_NO_HEADER_INDEX)) {
      throw HttpException("WinHttpQueryHeaders(status code) failed");
    }
    return status_code;
  }

  static std::wstring QueryRawHeaders(HINTERNET request) {
    DWORD size = 0;
    WinHttpQueryHeaders(
        request,
        WINHTTP_QUERY_RAW_HEADERS_CRLF,
        WINHTTP_HEADER_NAME_BY_INDEX,
        WINHTTP_NO_OUTPUT_BUFFER,
        &size,
        WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
      throw HttpException(LastErrorText("WinHttpQueryHeaders(raw headers size)"));
    }

    std::wstring buffer(size / sizeof(wchar_t), L'\0');
    if (!WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            WINHTTP_HEADER_NAME_BY_INDEX,
            buffer.data(),
            &size,
            WINHTTP_NO_HEADER_INDEX)) {
      throw HttpException(LastErrorText("WinHttpQueryHeaders(raw headers)"));
    }

    while (!buffer.empty() && buffer.back() == L'\0') {
      buffer.pop_back();
    }
    return buffer;
  }

  static std::string ReadBody(HINTERNET request) {
    std::string body;
    while (true) {
      DWORD bytes_available = 0;
      if (!WinHttpQueryDataAvailable(request, &bytes_available)) {
        throw HttpException(LastErrorText("WinHttpQueryDataAvailable"));
      }
      if (bytes_available == 0) {
        break;
      }

      std::string chunk(bytes_available, '\0');
      DWORD bytes_read = 0;
      if (!WinHttpReadData(request, chunk.data(), bytes_available, &bytes_read)) {
        throw HttpException(LastErrorText("WinHttpReadData"));
      }
      chunk.resize(bytes_read);
      body += chunk;
    }
    return body;
  }

  std::string BuildCookieHeader() const {
    std::ostringstream stream;
    bool first = true;
    for (const auto& entry : cookies_) {
      if (!first) {
        stream << "; ";
      }
      first = false;
      stream << entry.first << "=" << entry.second;
    }
    return stream.str();
  }

  void UpdateCookies(const std::wstring& raw_headers) {
    std::string headers = WideToUtf8(raw_headers);
    std::size_t position = 0;
    while (position < headers.size()) {
      std::size_t next = headers.find("\r\n", position);
      std::string line = headers.substr(position, next == std::string::npos ? std::string::npos : next - position);
      if (StartsWithCaseInsensitive(line, "Set-Cookie:")) {
        std::string value = Trim(line.substr(11));
        const std::size_t semi = value.find(';');
        if (semi != std::string::npos) {
          value = value.substr(0, semi);
        }
        const std::size_t eq = value.find('=');
        if (eq != std::string::npos) {
          const std::string name = Trim(value.substr(0, eq));
          const std::string cookie_value = Trim(value.substr(eq + 1));
          if (!name.empty()) {
            cookies_[name] = cookie_value;
          }
        }
      }
      if (next == std::string::npos) {
        break;
      }
      position = next + 2;
    }
  }

  UrlParts url_;
  ScopedWinHttpHandle session_;
  ScopedWinHttpHandle connection_;
  std::map<std::string, std::string> cookies_;
  std::mutex mutex_;
};

class ClashControllerClient {
 public:
  ClashControllerClient(std::string base_url, std::string secret)
      : url_(ParseUrl(base_url)),
        secret_(std::move(secret)),
        session_(WinHttpOpen(Utf8ToWide("study_cuda_miner/0.1").c_str(),
                             WINHTTP_ACCESS_TYPE_NO_PROXY,
                             WINHTTP_NO_PROXY_NAME,
                             WINHTTP_NO_PROXY_BYPASS,
                             0)),
        connection_(nullptr) {
    if (!session_) {
      throw HttpException("WinHttpOpen failed");
    }
    WinHttpSetTimeouts(session_.get(), 3000, 3000, 5000, 5000);
    connection_ = ScopedWinHttpHandle(
        WinHttpConnect(session_.get(), url_.host.c_str(), url_.port, 0));
    if (!connection_) {
      throw HttpException("WinHttpConnect failed");
    }
  }

  json GetProxies() {
    return RequestJson(L"GET", "/proxies", std::nullopt);
  }

  std::vector<std::string> ListGroupNames() {
    const json payload = GetProxies();
    const auto proxies_it = payload.find("proxies");
    if (proxies_it == payload.end() || !proxies_it->is_object()) {
      throw std::runtime_error("clash controller returned no proxies object");
    }

    std::vector<std::string> groups;
    for (auto it = proxies_it->begin(); it != proxies_it->end(); ++it) {
      if (!it.value().is_object()) {
        continue;
      }
      const std::string type = JsonStringOr(it.value(), "type");
      if (type == "Selector" || type == "URLTest" || type == "Fallback" || type == "LoadBalance") {
        groups.push_back(it.key());
      }
    }
    std::sort(groups.begin(), groups.end());
    return groups;
  }

  void SelectProxy(const std::string& group, const std::string& proxy_name) {
    json body = {{"name", proxy_name}};
    RequestJson(L"PUT", "/proxies/" + UrlEncodePathSegment(group), body.dump());
  }

  std::string RotateGroup(const std::string& group_name) {
    const json payload = GetProxies();
    const auto proxies_it = payload.find("proxies");
    if (proxies_it == payload.end() || !proxies_it->is_object()) {
      throw std::runtime_error("clash controller returned no proxies object");
    }

    const auto group_it = proxies_it->find(group_name);
    if (group_it == proxies_it->end() || !group_it->is_object()) {
      throw std::runtime_error("proxy group not found: " + group_name);
    }

    const std::string current = JsonStringOr(*group_it, "now");
    std::vector<std::string> candidates;
    const auto all_it = group_it->find("all");
    if (all_it != group_it->end() && all_it->is_array()) {
      for (const auto& item : *all_it) {
        if (!item.is_string()) {
          continue;
        }
        const std::string name = item.get<std::string>();
        if (IsUsableProxyCandidate(name)) {
          candidates.push_back(name);
        }
      }
    }

    if (candidates.empty()) {
      throw std::runtime_error("no usable proxy candidates in group: " + group_name);
    }

    std::size_t next_index = 0;
    const auto current_it = std::find(candidates.begin(), candidates.end(), current);
    if (current_it != candidates.end()) {
      next_index = static_cast<std::size_t>((std::distance(candidates.begin(), current_it) + 1) % candidates.size());
    }
    const std::string next_proxy = candidates[next_index];
    SelectProxy(group_name, next_proxy);
    return next_proxy;
  }

 private:
  static std::string UrlEncodePathSegment(const std::string& text) {
    std::ostringstream stream;
    stream << std::uppercase << std::hex;
    for (const unsigned char ch : text) {
      const bool safe =
          (ch >= 'A' && ch <= 'Z') ||
          (ch >= 'a' && ch <= 'z') ||
          (ch >= '0' && ch <= '9') ||
          ch == '-' || ch == '_' || ch == '.' || ch == '~';
      if (safe) {
        stream << static_cast<char>(ch);
      } else {
        stream << '%' << std::setw(2) << std::setfill('0') << static_cast<int>(ch);
      }
    }
    return stream.str();
  }

  json RequestJson(
      const wchar_t* method,
      const std::string& endpoint,
      const std::optional<std::string>& body) {
    std::scoped_lock lock(mutex_);

    std::wstring path = url_.path_prefix;
    path += Utf8ToWide(endpoint);
    const DWORD flags = url_.secure ? WINHTTP_FLAG_SECURE : 0;

    ScopedWinHttpHandle request(
        WinHttpOpenRequest(connection_.get(),
                           method,
                           path.c_str(),
                           nullptr,
                           WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES,
                           flags));
    if (!request) {
      throw HttpException(LastErrorText("WinHttpOpenRequest"));
    }

    std::wstring headers = L"Accept: application/json\r\nAccept-Encoding: identity\r\n";
    if (!secret_.empty()) {
      headers += L"Authorization: Bearer " + Utf8ToWide(secret_) + L"\r\n";
    }
    if (body.has_value()) {
      headers += L"Content-Type: application/json\r\n";
    }

    if (!WinHttpAddRequestHeaders(
            request.get(),
            headers.c_str(),
            static_cast<DWORD>(-1),
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE)) {
      throw HttpException(LastErrorText("WinHttpAddRequestHeaders"));
    }

    LPVOID request_body = WINHTTP_NO_REQUEST_DATA;
    DWORD request_body_size = 0;
    if (body.has_value() && !body->empty()) {
      request_body = const_cast<char*>(body->data());
      request_body_size = static_cast<DWORD>(body->size());
    }

    if (!WinHttpSendRequest(
            request.get(),
            WINHTTP_NO_ADDITIONAL_HEADERS,
            0,
            request_body,
            request_body_size,
            request_body_size,
            0)) {
      throw HttpException(LastErrorText("WinHttpSendRequest"));
    }

    if (!WinHttpReceiveResponse(request.get(), nullptr)) {
      throw HttpException(LastErrorText("WinHttpReceiveResponse"));
    }

    DWORD status_code = 0;
    DWORD size = sizeof(status_code);
    if (!WinHttpQueryHeaders(
            request.get(),
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &size,
            WINHTTP_NO_HEADER_INDEX)) {
      throw HttpException(LastErrorText("WinHttpQueryHeaders(status code)"));
    }

    std::string response_body;
    while (true) {
      DWORD bytes_available = 0;
      if (!WinHttpQueryDataAvailable(request.get(), &bytes_available)) {
        throw HttpException(LastErrorText("WinHttpQueryDataAvailable"));
      }
      if (bytes_available == 0) {
        break;
      }

      std::string chunk(bytes_available, '\0');
      DWORD bytes_read = 0;
      if (!WinHttpReadData(request.get(), chunk.data(), bytes_available, &bytes_read)) {
        throw HttpException(LastErrorText("WinHttpReadData"));
      }
      chunk.resize(bytes_read);
      response_body += chunk;
    }

    json parsed = json::object();
    if (!response_body.empty()) {
      parsed = json::parse(response_body);
    }

    if (status_code >= 400) {
      throw HttpException("clash controller HTTP " + std::to_string(status_code) + " body=" + response_body);
    }

    return parsed;
  }

  UrlParts url_;
  std::string secret_;
  ScopedWinHttpHandle session_;
  ScopedWinHttpHandle connection_;
  std::mutex mutex_;
};

struct PoolStats {
  int invite_unused = 0;
  int balance_unused = 0;
};

struct Challenge {
  bool ok = false;
  int challenge_id = 0;
  int round_id = 0;
  int difficulty_bits = 0;
  int memory_cost_mb = 0;
  int parallelism = 1;
  int time_cost = 1;
  std::string seed;
  std::string session_salt;
  std::string visitor_id;
  std::string expires_at;
  std::string admin_lock;
  PoolStats pool_stats;
};

struct StatusSnapshot {
  bool enabled = false;
  bool desktop_only = true;
  std::string admin_lock;
  PoolStats pool_stats;
  int difficulty_bits = 0;
  int memory_cost_mb = 0;
  int parallelism = 1;
  int time_cost = 1;
  int round_id = 0;
  std::string expires_at;
};

struct SubmitOutcome {
  std::string result;
  std::string message;
  std::string invite_code;
  std::string code_type;
  double balance_amount = 0.0;
  json raw_payload = json::object();
};

struct MinerOptions {
  std::string base_url = "https://sub.hdd.sb";
  std::string clash_controller = "";
  std::string clash_secret = "";
  std::string clash_group = "手动选择";
  std::size_t device_index = 0;
  std::size_t batch_size = 230;
  std::string preference = "balance";
  std::string output_jsonl = "codes.jsonl";
  bool precompute_refs = false;
  bool by_segment = false;
  bool verify_cpu = true;
  bool continuous = false;
  bool rotate_on_daily_quota = false;
  bool reset_session_on_daily_quota = true;
  int consecutive_error_limit = 5;
  int heartbeat_seconds = kDefaultHeartbeatSeconds;
  int daily_quota_wait_seconds = 3;
  std::uint64_t max_batches = 0;
  std::uint64_t nonce_start = 1;
  bool list_devices = false;
  bool list_clash_groups = false;
  bool benchmark_only = false;
  int benchmark_difficulty_bits = 16;
  int benchmark_memory_cost_mb = 128;
  int benchmark_time_cost = 3;
  int benchmark_parallelism = 1;
};

struct HashCandidate {
  std::uint64_t nonce = 0;
  std::array<std::uint8_t, kDigestSize> digest{};
};

class ConsecutiveErrorTracker {
 public:
  void Reset() {
    last_reason_.clear();
    count_ = 0;
  }

  int Record(const std::string& reason) {
    if (reason == last_reason_) {
      count_ += 1;
    } else {
      last_reason_ = reason;
      count_ = 1;
    }
    return count_;
  }

  const std::string& LastReason() const {
    return last_reason_;
  }

 private:
  std::string last_reason_;
  int count_ = 0;
};

void PrintSummary(
    std::uint64_t total_hashes,
    const std::chrono::steady_clock::time_point& start_time,
    std::uint64_t completed_batches,
    std::size_t batch_size) {
  const auto now = std::chrono::steady_clock::now();
  const double elapsed_seconds =
      std::chrono::duration<double>(now - start_time).count();
  const double rate = elapsed_seconds > 0.0 ? static_cast<double>(total_hashes) / elapsed_seconds : 0.0;
  std::cout << "Summary hashes=" << total_hashes
            << " elapsed_s=" << elapsed_seconds
            << " rate_hps=" << FormatRate(rate)
            << " batches=" << completed_batches
            << " batch_size=" << batch_size << "\n";
}

StatusSnapshot ParseStatus(const json& payload) {
  StatusSnapshot status;
  status.enabled = JsonBoolOr(payload, "enabled", false);
  status.desktop_only = JsonBoolOr(payload, "desktop_only", true);
  status.admin_lock = JsonStringOr(payload, "admin_lock", "any");

  const auto pool_it = payload.find("pool_stats");
  if (pool_it != payload.end() && pool_it->is_object()) {
    status.pool_stats.invite_unused = JsonNumberOr<int>(*pool_it, "invite_unused", 0);
    status.pool_stats.balance_unused = JsonNumberOr<int>(*pool_it, "balance_unused", 0);
  }

  const auto round_it = payload.find("current_round");
  if (round_it != payload.end() && round_it->is_object()) {
    status.difficulty_bits = JsonNumberOr<int>(*round_it, "difficulty_bits", 0);
    status.memory_cost_mb = JsonNumberOr<int>(*round_it, "memory_cost_mb", 0);
    status.parallelism = std::max(1, JsonNumberOr<int>(*round_it, "parallelism", 1));
    status.time_cost = std::max(1, JsonNumberOr<int>(*round_it, "time_cost", 1));
    status.round_id = JsonNumberOr<int>(*round_it, "id", 0);
    status.expires_at = JsonStringOr(*round_it, "expires_at");
  }

  return status;
}

Challenge ParseChallenge(const json& payload) {
  Challenge challenge;
  challenge.ok = JsonBoolOr(payload, "ok", false);
  challenge.challenge_id = JsonNumberOr<int>(payload, "challenge_id", 0);
  challenge.round_id = JsonNumberOr<int>(payload, "round_id", 0);
  challenge.difficulty_bits = JsonNumberOr<int>(payload, "difficulty_bits", 0);
  challenge.memory_cost_mb = JsonNumberOr<int>(payload, "memory_cost_mb", 0);
  challenge.parallelism = std::max(1, JsonNumberOr<int>(payload, "parallelism", 1));
  challenge.time_cost = std::max(1, JsonNumberOr<int>(payload, "time_cost", 1));
  challenge.seed = JsonStringOr(payload, "seed");
  challenge.session_salt = JsonStringOr(payload, "session_salt");
  challenge.visitor_id = JsonStringOr(payload, "visitor_id");
  challenge.expires_at = JsonStringOr(payload, "expires_at");
  challenge.admin_lock = JsonStringOr(payload, "admin_lock", "any");

  const auto pool_it = payload.find("pool_stats");
  if (pool_it != payload.end() && pool_it->is_object()) {
    challenge.pool_stats.invite_unused = JsonNumberOr<int>(*pool_it, "invite_unused", 0);
    challenge.pool_stats.balance_unused = JsonNumberOr<int>(*pool_it, "balance_unused", 0);
  }

  return challenge;
}

SubmitOutcome ParseSubmitOutcome(const json& payload) {
  SubmitOutcome outcome;
  outcome.raw_payload = payload;
  outcome.result = JsonStringOr(payload, "result");
  outcome.message = JsonStringOr(payload, "message");
  outcome.invite_code = JsonStringOr(payload, "invite_code");
  if (outcome.invite_code.empty()) {
    outcome.invite_code = JsonStringOr(payload, "code");
  }
  if (outcome.invite_code.empty()) {
    outcome.invite_code = JsonStringOr(payload, "balance_code");
  }
  outcome.code_type = JsonStringOr(payload, "code_type");
  if (outcome.code_type.empty()) {
    outcome.code_type = JsonStringOr(payload, "type");
  }
  outcome.balance_amount = JsonNumberOr<double>(
      payload,
      "balance_amount",
      JsonNumberOr<double>(payload, "amount", 0.0));
  return outcome;
}

std::string ResolvePreference(
    const std::string& requested,
    const std::string& admin_lock,
    const PoolStats& pool_stats) {
  if (admin_lock == "invite-only") {
    return "invite";
  }
  if (admin_lock == "balance-only") {
    return "balance";
  }

  std::string choice = requested;
  if (choice == "auto" || choice.empty()) {
    if (pool_stats.invite_unused > 0) {
      choice = "invite";
    } else {
      choice = "balance";
    }
  }

  if (choice == "invite" && pool_stats.invite_unused <= 0 && pool_stats.balance_unused > 0) {
    choice = "balance";
  }
  if (choice == "balance" && pool_stats.balance_unused <= 0 && pool_stats.invite_unused > 0) {
    choice = "invite";
  }
  if (choice != "invite" && choice != "balance") {
    choice = "balance";
  }
  return choice;
}

class CudaBatchHasher {
 public:
  CudaBatchHasher(const MinerOptions& options, const Challenge& challenge)
      : device_index_(options.device_index),
        batch_size_(options.batch_size),
        by_segment_(options.by_segment),
        precompute_refs_(options.precompute_refs),
        time_cost_(challenge.time_cost),
        memory_cost_mb_(challenge.memory_cost_mb),
        parallelism_(challenge.parallelism),
        payload_prefix_(BuildPayloadPrefix(
            challenge.seed,
            challenge.round_id,
            challenge.visitor_id,
            challenge.challenge_id,
            challenge.session_salt)),
        salt_(challenge.seed),
        payload_stride_(payload_prefix_.size() + 24),
        payload_storage_(options.batch_size * payload_stride_, '\0'),
        password_ptrs_(options.batch_size),
        password_sizes_(options.batch_size),
        global_() {
    const auto& devices = global_.getAllDevices();
    if (devices.empty()) {
      throw std::runtime_error("no CUDA devices available");
    }
    if (options.device_index >= devices.size()) {
      throw std::runtime_error("CUDA device index out of range");
    }

    device_ = devices.at(options.device_index);
    params_ = std::make_unique<argon2::Argon2Params>(
        kDigestSize,
        salt_.data(),
        salt_.size(),
        nullptr,
        0,
        nullptr,
        0,
        static_cast<std::size_t>(challenge.time_cost),
        static_cast<std::size_t>(challenge.memory_cost_mb) * 1024U,
        static_cast<std::size_t>(challenge.parallelism));
    program_ = std::make_unique<argon2::cuda::ProgramContext>(
        &global_,
        std::vector<argon2::cuda::Device>{device_},
        argon2::ARGON2_ID,
        argon2::ARGON2_VERSION_13);
    processing_unit_ = std::make_unique<argon2::cuda::ProcessingUnit>(
        program_.get(),
        params_.get(),
        &device_,
        options.batch_size,
        options.by_segment,
        options.precompute_refs);
  }

  bool CanReuse(const MinerOptions& options, const Challenge& challenge) const {
    return options.device_index == device_index_ &&
           options.batch_size == batch_size_ &&
           options.by_segment == by_segment_ &&
           options.precompute_refs == precompute_refs_ &&
           challenge.time_cost == time_cost_ &&
           challenge.memory_cost_mb == memory_cost_mb_ &&
           challenge.parallelism == parallelism_;
  }

  void ResetChallenge(const Challenge& challenge) {
    payload_prefix_ = BuildPayloadPrefix(
        challenge.seed,
        challenge.round_id,
        challenge.visitor_id,
        challenge.challenge_id,
        challenge.session_salt);
    salt_ = challenge.seed;
    params_->setSalt(salt_.data(), salt_.size());

    const std::size_t required_stride = payload_prefix_.size() + 24;
    if (required_stride > payload_stride_) {
      payload_stride_ = required_stride;
      payload_storage_.assign(batch_size_ * payload_stride_, '\0');
    }
  }

  std::string DeviceInfo() const {
    return device_.getInfo();
  }

  std::vector<HashCandidate> HashBatch(
      const std::string& payload_prefix,
      std::uint64_t nonce_start,
      std::size_t batch_size) {
    std::vector<HashCandidate> results(batch_size);
    if (payload_prefix != payload_prefix_) {
      throw std::runtime_error("payload prefix changed unexpectedly inside CudaBatchHasher");
    }

    for (std::size_t index = 0; index < batch_size; ++index) {
      const std::uint64_t nonce = nonce_start + index;
      char* slot = payload_storage_.data() + index * payload_stride_;
      std::memcpy(slot, payload_prefix_.data(), payload_prefix_.size());
      auto* digits_begin = slot + payload_prefix_.size();
      auto conversion = std::to_chars(digits_begin, slot + payload_stride_, nonce);
      if (conversion.ec != std::errc()) {
        throw std::runtime_error("failed to format nonce");
      }
      password_ptrs_[index] = slot;
      password_sizes_[index] = static_cast<std::size_t>(conversion.ptr - slot);
      results[index].nonce = nonce;
    }

    processing_unit_->setPasswordsBatch(
        password_ptrs_.data(),
        password_sizes_.data(),
        batch_size);

    processing_unit_->beginProcessing();
    processing_unit_->endProcessing();

    processing_unit_->getHashesBatch(
        reinterpret_cast<std::uint8_t *>(results.data()) + offsetof(HashCandidate, digest),
        sizeof(HashCandidate),
        batch_size);

    return results;
  }

 private:
  std::size_t device_index_ = 0;
  std::size_t batch_size_ = 0;
  bool by_segment_ = true;
  bool precompute_refs_ = true;
  int time_cost_ = 0;
  int memory_cost_mb_ = 0;
  int parallelism_ = 0;
  std::string payload_prefix_;
  std::string salt_;
  std::size_t payload_stride_;
  std::vector<char> payload_storage_;
  std::vector<const void*> password_ptrs_;
  std::vector<std::size_t> password_sizes_;
  argon2::cuda::GlobalContext global_;
  argon2::cuda::Device device_;
  std::unique_ptr<argon2::Argon2Params> params_;
  std::unique_ptr<argon2::cuda::ProgramContext> program_;
  std::unique_ptr<argon2::cuda::ProcessingUnit> processing_unit_;
};

std::array<std::uint8_t, kDigestSize> ComputeCpuReference(
    const Challenge& challenge,
    std::uint64_t nonce) {
  const std::string payload = BuildPayloadPrefix(
                                  challenge.seed,
                                  challenge.round_id,
                                  challenge.visitor_id,
                                  challenge.challenge_id,
                                  challenge.session_salt) +
                              std::to_string(nonce);

  std::array<std::uint8_t, kDigestSize> digest{};
  const int rc = argon2id_hash_raw(
      static_cast<std::uint32_t>(challenge.time_cost),
      static_cast<std::uint32_t>(challenge.memory_cost_mb * 1024),
      static_cast<std::uint32_t>(challenge.parallelism),
      payload.data(),
      payload.size(),
      challenge.seed.data(),
      challenge.seed.size(),
      digest.data(),
      digest.size());
  if (rc != ARGON2_OK) {
    throw std::runtime_error(std::string("argon2id_hash_raw failed: ") + argon2_error_message(rc));
  }
  return digest;
}

class HeartbeatState {
 public:
  void Stop() {
    stop_requested_.store(true);
  }

  bool StopRequested() const {
    return stop_requested_.load();
  }

  void MarkInvalid(std::string reason) {
    {
      std::scoped_lock lock(mutex_);
      reason_ = std::move(reason);
    }
    invalid_.store(true);
  }

  bool Invalid() const {
    return invalid_.load();
  }

  std::string Reason() const {
    std::scoped_lock lock(mutex_);
    return reason_;
  }

 private:
  std::atomic_bool stop_requested_{false};
  std::atomic_bool invalid_{false};
  mutable std::mutex mutex_;
  std::string reason_;
};

void PrintHelp() {
  std::cout
      << "study_cuda_miner\n"
      << "  --list-devices\n"
      << "  --list-clash-groups\n"
      << "  --benchmark-only\n"
      << "  --continuous\n"
      << "  --base-url <url>\n"
      << "  --clash-controller <url>\n"
      << "  --clash-secret <secret>\n"
      << "  --clash-group <name>\n"
      << "  --rotate-on-daily-quota\n"
      << "  --no-reset-session-on-daily-quota\n"
      << "  --consecutive-error-limit <count>\n"
      << "  --daily-quota-wait-seconds <seconds>\n"
      << "  --device <index>\n"
      << "  --batch-size <count>\n"
      << "  --output-jsonl <path>\n"
      << "  --preference <auto|invite|balance>\n"
      << "  --kernel-mode <segment|oneshot>\n"
      << "  --no-precompute\n"
      << "  --no-verify\n"
      << "  --heartbeat-seconds <seconds>\n"
      << "  --max-batches <count>\n"
      << "  --nonce-start <value>\n"
      << "  --difficulty-bits <bits>\n"
      << "  --memory-cost-mb <mb>\n"
      << "  --time-cost <count>\n"
      << "  --parallelism <count>\n";
}

MinerOptions ParseArguments(int argc, char** argv) {
  MinerOptions options;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto require_value = [&](const char* name) -> std::string {
      if (i + 1 >= argc) {
        throw std::runtime_error(std::string("missing value for ") + name);
      }
      return argv[++i];
    };

    if (arg == "--help" || arg == "-h") {
      PrintHelp();
      std::exit(0);
    } else if (arg == "--list-devices") {
      options.list_devices = true;
    } else if (arg == "--list-clash-groups") {
      options.list_clash_groups = true;
    } else if (arg == "--benchmark-only") {
      options.benchmark_only = true;
    } else if (arg == "--continuous") {
      options.continuous = true;
    } else if (arg == "--base-url") {
      options.base_url = require_value("--base-url");
    } else if (arg == "--clash-controller") {
      options.clash_controller = require_value("--clash-controller");
    } else if (arg == "--clash-secret") {
      options.clash_secret = require_value("--clash-secret");
    } else if (arg == "--clash-group") {
      options.clash_group = require_value("--clash-group");
    } else if (arg == "--rotate-on-daily-quota") {
      options.rotate_on_daily_quota = true;
    } else if (arg == "--no-reset-session-on-daily-quota") {
      options.reset_session_on_daily_quota = false;
    } else if (arg == "--consecutive-error-limit") {
      options.consecutive_error_limit = std::max(0, std::stoi(require_value("--consecutive-error-limit")));
    } else if (arg == "--daily-quota-wait-seconds") {
      options.daily_quota_wait_seconds = std::max(0, std::stoi(require_value("--daily-quota-wait-seconds")));
    } else if (arg == "--device") {
      options.device_index = static_cast<std::size_t>(std::stoull(require_value("--device")));
    } else if (arg == "--batch-size") {
      options.batch_size = static_cast<std::size_t>(std::stoull(require_value("--batch-size")));
    } else if (arg == "--output-jsonl") {
      options.output_jsonl = require_value("--output-jsonl");
    } else if (arg == "--preference") {
      options.preference = ToLower(require_value("--preference"));
    } else if (arg == "--kernel-mode") {
      const std::string mode = ToLower(require_value("--kernel-mode"));
      if (mode == "segment") {
        options.by_segment = true;
      } else if (mode == "oneshot") {
        options.by_segment = false;
      } else {
        throw std::runtime_error("kernel mode must be 'segment' or 'oneshot'");
      }
    } else if (arg == "--no-precompute") {
      options.precompute_refs = false;
    } else if (arg == "--no-verify") {
      options.verify_cpu = false;
    } else if (arg == "--heartbeat-seconds") {
      options.heartbeat_seconds = std::max(1, std::stoi(require_value("--heartbeat-seconds")));
    } else if (arg == "--max-batches") {
      options.max_batches = std::stoull(require_value("--max-batches"));
    } else if (arg == "--nonce-start") {
      options.nonce_start = std::stoull(require_value("--nonce-start"));
    } else if (arg == "--difficulty-bits") {
      options.benchmark_difficulty_bits = std::stoi(require_value("--difficulty-bits"));
    } else if (arg == "--memory-cost-mb") {
      options.benchmark_memory_cost_mb = std::stoi(require_value("--memory-cost-mb"));
    } else if (arg == "--time-cost") {
      options.benchmark_time_cost = std::stoi(require_value("--time-cost"));
    } else if (arg == "--parallelism") {
      options.benchmark_parallelism = std::stoi(require_value("--parallelism"));
    } else {
      throw std::runtime_error("unknown argument: " + arg);
    }
  }

  if (options.batch_size == 0) {
    throw std::runtime_error("batch size must be greater than zero");
  }
  if (options.preference != "auto" && options.preference != "invite" && options.preference != "balance") {
    throw std::runtime_error("preference must be auto, invite, or balance");
  }
  return options;
}

bool IsUsableProxyCandidate(const std::string& name) {
  if (name.empty()) {
    return false;
  }
  if (name == "DIRECT" || name == "REJECT" || name == "自动选择" || name == "手动选择") {
    return false;
  }
  if (StartsWithCaseInsensitive(name, "Expire:") ||
      StartsWithCaseInsensitive(name, "Traffic:") ||
      StartsWithCaseInsensitive(name, "Sync:")) {
    return false;
  }
  return true;
}

void AppendCodeJsonl(
    const MinerOptions& options,
    const Challenge& challenge,
    const std::string& preference,
    const HashCandidate& candidate,
    const SubmitOutcome& outcome,
    std::uint64_t total_hashes,
    std::uint64_t completed_batches,
    const std::chrono::steady_clock::time_point& start_time,
    std::size_t batch_size) {
  if (options.output_jsonl.empty()) {
    return;
  }

  const std::filesystem::path output_path(options.output_jsonl);
  if (output_path.has_parent_path()) {
    std::filesystem::create_directories(output_path.parent_path());
  }

  const auto now = std::chrono::system_clock::now();
  const auto now_seconds = std::chrono::time_point_cast<std::chrono::seconds>(now);
  const double elapsed_seconds =
      std::chrono::duration<double>(std::chrono::steady_clock::now() - start_time).count();
  const double rate = elapsed_seconds > 0.0 ? static_cast<double>(total_hashes) / elapsed_seconds : 0.0;

  json line = {
      {"timestamp_unix", std::chrono::duration_cast<std::chrono::seconds>(now_seconds.time_since_epoch()).count()},
      {"challenge_id", challenge.challenge_id},
      {"round_id", challenge.round_id},
      {"difficulty_bits", challenge.difficulty_bits},
      {"memory_cost_mb", challenge.memory_cost_mb},
      {"time_cost", challenge.time_cost},
      {"parallelism", challenge.parallelism},
      {"preference", preference},
      {"nonce", std::to_string(candidate.nonce)},
      {"digest", BytesToHex(candidate.digest)},
      {"leading_zero_bits", CountLeadingZeroBits(candidate.digest)},
      {"code_type", outcome.code_type},
      {"code", outcome.invite_code},
      {"balance_amount", outcome.balance_amount},
      {"result", outcome.result},
      {"message", outcome.message},
      {"hashes", total_hashes},
      {"elapsed_s", elapsed_seconds},
      {"rate_hps", rate},
      {"batches", completed_batches},
      {"batch_size", batch_size},
  };

  json submit_extra = outcome.raw_payload;
  for (const auto* key : {
           "result",
           "message",
           "invite_code",
           "code",
           "balance_code",
           "code_type",
           "type",
           "balance_amount",
           "amount",
       }) {
    submit_extra.erase(key);
  }
  if (!submit_extra.empty()) {
    line["submit_extra"] = submit_extra;
  }

  std::ofstream stream(output_path, std::ios::app);
  if (!stream) {
    throw std::runtime_error("failed to open JSONL output: " + output_path.string());
  }
  stream << line.dump() << "\n";
}

Challenge MakeBenchmarkChallenge(const MinerOptions& options) {
  Challenge challenge;
  challenge.ok = true;
  challenge.challenge_id = 1;
  challenge.round_id = 1;
  challenge.difficulty_bits = options.benchmark_difficulty_bits;
  challenge.memory_cost_mb = options.benchmark_memory_cost_mb;
  challenge.parallelism = options.benchmark_parallelism;
  challenge.time_cost = options.benchmark_time_cost;
  challenge.seed = "0bb2042de663de36ff15e9b4418d78af";
  challenge.session_salt = "benchmark_session";
  challenge.visitor_id = "benchmark_visitor";
  challenge.expires_at = "offline";
  challenge.admin_lock = "any";
  challenge.pool_stats.invite_unused = 999999;
  challenge.pool_stats.balance_unused = 999999;
  return challenge;
}

void ListDevices() {
  argon2::cuda::GlobalContext global;
  const auto& devices = global.getAllDevices();
  if (devices.empty()) {
    std::cout << "No CUDA devices found.\n";
    return;
  }
  for (std::size_t index = 0; index < devices.size(); ++index) {
    std::cout << "[" << index << "] " << devices[index].getInfo() << "\n";
  }
}

void ListClashGroups(const MinerOptions& options) {
  if (options.clash_controller.empty()) {
    throw std::runtime_error("--list-clash-groups requires --clash-controller");
  }
  ClashControllerClient client(options.clash_controller, options.clash_secret);
  const auto groups = client.ListGroupNames();
  if (groups.empty()) {
    std::cout << "No selectable Clash groups found.\n";
    return;
  }
  for (const auto& name : groups) {
    std::cout << name << "\n";
  }
}

BOOL WINAPI ConsoleHandler(DWORD signal) {
  switch (signal) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
      g_stop_requested.store(true);
      return TRUE;
    default:
      return FALSE;
  }
}

void HeartbeatLoop(
    ApiClient* client,
    HeartbeatState* state,
    int heartbeat_seconds,
    int challenge_id,
    int round_id) {
  while (!state->StopRequested() && !g_stop_requested.load()) {
    for (int second = 0; second < heartbeat_seconds; ++second) {
      if (state->StopRequested() || g_stop_requested.load()) {
        return;
      }
      std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    if (state->StopRequested() || g_stop_requested.load()) {
      return;
    }

    try {
      const json payload = client->SendHeartbeat(challenge_id, round_id);
      const bool ok = JsonBoolOr(payload, "ok", false);
      if (!ok) {
        const std::string result = JsonStringOr(payload, "result", JsonStringOr(payload, "challenge_status", "heartbeat_failed"));
        state->MarkInvalid(result);
        return;
      }
    } catch (const std::exception& error) {
      state->MarkInvalid(std::string("heartbeat_error: ") + error.what());
      return;
    }
  }
}

void PrintStatusSummary(const StatusSnapshot& status, const std::string& preference) {
  std::cout << "Pool enabled=" << (status.enabled ? "true" : "false")
            << " desktop_only=" << (status.desktop_only ? "true" : "false")
            << " round=" << status.round_id
            << " difficulty=" << status.difficulty_bits
            << " memory_mb=" << status.memory_cost_mb
            << " time_cost=" << status.time_cost
            << " parallelism=" << status.parallelism
            << " invite_unused=" << status.pool_stats.invite_unused
            << " balance_unused=" << status.pool_stats.balance_unused
            << " preference=" << preference << "\n";
}

int RunMiner(const MinerOptions& options) {
  ApiClient client(options.base_url);
  ConsecutiveErrorTracker error_tracker;
  std::unique_ptr<CudaBatchHasher> hasher;
  std::unique_ptr<ClashControllerClient> clash_controller;
  if (options.rotate_on_daily_quota) {
    if (options.clash_controller.empty()) {
      throw std::runtime_error("--rotate-on-daily-quota requires --clash-controller");
    }
    clash_controller = std::make_unique<ClashControllerClient>(
        options.clash_controller,
        options.clash_secret);
  }

  const StatusSnapshot status = ParseStatus(client.GetStatus());
  std::string preference = ResolvePreference(options.preference, status.admin_lock, status.pool_stats);
  PrintStatusSummary(status, preference);

  while (!g_stop_requested.load()) {
    const json challenge_payload = client.GetChallenge();
    const Challenge challenge = ParseChallenge(challenge_payload);
    if (!challenge.ok) {
      const std::string result = JsonStringOr(challenge_payload, "result", "challenge_unavailable");
      const std::string message = JsonStringOr(challenge_payload, "message");
      const std::string reason_key = result.empty() ? "challenge_unavailable" : result;
      std::cout << "Challenge unavailable: result=" << result;
      if (!message.empty()) {
        std::cout << " message=" << message;
      }
      std::cout << "\n";
      if (result == "daily_quota_reached") {
        bool handled = false;
        if (options.reset_session_on_daily_quota) {
          try {
            client.ResetSession();
            std::cout << "Reset miner session cookies due to daily quota.\n";
            if (options.daily_quota_wait_seconds > 0) {
              std::this_thread::sleep_for(std::chrono::seconds(options.daily_quota_wait_seconds));
            }
            const StatusSnapshot refreshed_status = ParseStatus(client.GetStatus());
            preference = ResolvePreference(options.preference, refreshed_status.admin_lock, refreshed_status.pool_stats);
            PrintStatusSummary(refreshed_status, preference);
            handled = true;
          } catch (const std::exception& error) {
            std::cout << "Session reset failed: " << error.what() << "\n";
          }
        }
        if (!handled && clash_controller) {
          try {
            const std::string next_proxy = clash_controller->RotateGroup(options.clash_group);
            std::cout << "Rotated clash group '" << options.clash_group
                      << "' to '" << next_proxy << "' due to daily quota.\n";
            if (options.daily_quota_wait_seconds > 0) {
              std::this_thread::sleep_for(std::chrono::seconds(options.daily_quota_wait_seconds));
            }
            handled = true;
          } catch (const std::exception& error) {
            std::cout << "Clash rotation failed: " << error.what() << "\n";
          }
        }
        if (handled) {
          if (options.consecutive_error_limit > 0) {
            const int streak = error_tracker.Record(reason_key);
            std::cout << "Consecutive error streak: " << streak
                      << "/" << options.consecutive_error_limit
                      << " reason=" << error_tracker.LastReason() << "\n";
            if (streak >= options.consecutive_error_limit) {
              std::cout << "Stopping after repeated recoverable errors.\n";
              return 1;
            }
          }
          continue;
        }
      }
      if (options.consecutive_error_limit > 0) {
        const int streak = error_tracker.Record(reason_key);
        std::cout << "Consecutive error streak: " << streak
                  << "/" << options.consecutive_error_limit
                  << " reason=" << error_tracker.LastReason() << "\n";
        if (streak >= options.consecutive_error_limit) {
          std::cout << "Stopping after repeated challenge errors.\n";
          return 1;
        }
      }
      std::this_thread::sleep_for(std::chrono::seconds(3));
      continue;
    }

    error_tracker.Reset();
    preference = ResolvePreference(options.preference, challenge.admin_lock, challenge.pool_stats);
    const std::string payload_prefix = BuildPayloadPrefix(
        challenge.seed,
        challenge.round_id,
        challenge.visitor_id,
        challenge.challenge_id,
        challenge.session_salt);

    std::cout << "Challenge #" << challenge.challenge_id
              << " round=" << challenge.round_id
              << " difficulty=" << challenge.difficulty_bits
              << " memory_mb=" << challenge.memory_cost_mb
              << " time_cost=" << challenge.time_cost
              << " parallelism=" << challenge.parallelism
              << " invite_unused=" << challenge.pool_stats.invite_unused
              << " balance_unused=" << challenge.pool_stats.balance_unused
              << " expires_at=" << challenge.expires_at
              << " preference=" << preference << "\n";

    if (!hasher || !hasher->CanReuse(options, challenge)) {
      hasher = std::make_unique<CudaBatchHasher>(options, challenge);
      std::cout << "Initialized CUDA work buffers for current challenge shape.\n";
    } else {
      hasher->ResetChallenge(challenge);
      std::cout << "Reused CUDA work buffers for next challenge.\n";
    }

    std::cout << "Using " << hasher->DeviceInfo()
              << " batch_size=" << options.batch_size
              << " kernel_mode=" << (options.by_segment ? "segment" : "oneshot")
              << " precompute=" << (options.precompute_refs ? "true" : "false")
              << "\n";

    HeartbeatState heartbeat_state;
    std::thread heartbeat_thread(
        HeartbeatLoop,
        &client,
        &heartbeat_state,
        options.heartbeat_seconds,
        challenge.challenge_id,
        challenge.round_id);

    bool solution_found = false;
    bool should_refresh = false;
    bool max_batches_reached = false;
    std::optional<HashCandidate> winning_candidate;
    std::optional<SubmitOutcome> winning_outcome;
    std::uint64_t next_nonce = options.nonce_start;
    std::uint64_t total_hashes = 0;
    std::uint64_t completed_batches = 0;
    const auto mining_start = std::chrono::steady_clock::now();
    auto last_report = mining_start;

    for (std::uint64_t batch_index = 0; !g_stop_requested.load(); ++batch_index) {
      if (options.max_batches > 0 && batch_index >= options.max_batches) {
        max_batches_reached = true;
        break;
      }
      if (heartbeat_state.Invalid()) {
        should_refresh = true;
        break;
      }

      const auto batch_begin = std::chrono::steady_clock::now();
      std::vector<HashCandidate> results = hasher->HashBatch(payload_prefix, next_nonce, options.batch_size);
      const auto batch_end = std::chrono::steady_clock::now();

      if (options.verify_cpu && batch_index == 0 && !results.empty()) {
        const auto cpu_digest = ComputeCpuReference(challenge, results.front().nonce);
        if (cpu_digest != results.front().digest) {
          throw std::runtime_error(
              "CPU/GPU digest mismatch at nonce " + std::to_string(results.front().nonce) +
              " gpu=" + BytesToHex(results.front().digest) +
              " cpu=" + BytesToHex(cpu_digest));
        }
        std::cout << "CPU/GPU verification passed at nonce " << results.front().nonce << "\n";
      }

      total_hashes += results.size();
      completed_batches += 1;
      next_nonce += results.size();

      for (const auto& candidate : results) {
        if (!MeetsDifficulty(candidate.digest, challenge.difficulty_bits)) {
          continue;
        }

        const std::string digest_hex = BytesToHex(candidate.digest);
        std::cout << "Candidate found nonce=" << candidate.nonce
                  << " leading_zero_bits=" << CountLeadingZeroBits(candidate.digest)
                  << " digest=" << digest_hex << "\n";

        const SubmitOutcome outcome = ParseSubmitOutcome(
            client.SubmitSolution(
                challenge.challenge_id,
                challenge.round_id,
                candidate.nonce,
                digest_hex,
                preference));

        if (!outcome.invite_code.empty()) {
          std::cout << "WIN code_type=" << outcome.code_type
                    << " code=" << outcome.invite_code;
          if (outcome.code_type == "balance") {
            std::cout << " amount=" << outcome.balance_amount;
          }
          std::cout << "\n";
          winning_candidate = candidate;
          winning_outcome = outcome;
          solution_found = true;
          break;
        }

        std::cout << "Submit result=" << outcome.result;
        if (!outcome.message.empty()) {
          std::cout << " message=" << outcome.message;
        }
        std::cout << "\n";

        if (outcome.result == "late" || outcome.result == "round_closed" ||
            outcome.result == "inventory_drained") {
          should_refresh = true;
          break;
        }
      }

      if (solution_found || should_refresh) {
        break;
      }

      const auto now = std::chrono::steady_clock::now();
      if (now - last_report >= std::chrono::seconds(1)) {
        const double elapsed_seconds =
            std::chrono::duration<double>(now - mining_start).count();
        const double batch_seconds =
            std::chrono::duration<double>(batch_end - batch_begin).count();
        const double rate = elapsed_seconds > 0.0 ? static_cast<double>(total_hashes) / elapsed_seconds : 0.0;
        std::cout << "Progress hashes=" << total_hashes
                  << " elapsed_s=" << elapsed_seconds
                  << " batch_s=" << batch_seconds
                  << " rate_hps=" << FormatRate(rate)
                  << " next_nonce=" << next_nonce << "\n";
        last_report = now;
      }
    }

    heartbeat_state.Stop();
    if (heartbeat_thread.joinable()) {
      heartbeat_thread.join();
    }

    if (solution_found) {
      if (winning_candidate.has_value() && winning_outcome.has_value()) {
        AppendCodeJsonl(
            options,
            challenge,
            preference,
            *winning_candidate,
            *winning_outcome,
            total_hashes,
            completed_batches,
            mining_start,
            options.batch_size);
      }
      PrintSummary(total_hashes, mining_start, completed_batches, options.batch_size);
      if (!options.continuous) {
        return 0;
      }
      std::cout << "Continuous mode: fetching the next challenge.\n";
      continue;
    }
    if (g_stop_requested.load()) {
      PrintSummary(total_hashes, mining_start, completed_batches, options.batch_size);
      break;
    }
    if (max_batches_reached) {
      PrintSummary(total_hashes, mining_start, completed_batches, options.batch_size);
      std::cout << "Reached --max-batches without a solution.\n";
      return 0;
    }

    std::string refresh_reason = heartbeat_state.Reason();
    PrintSummary(total_hashes, mining_start, completed_batches, options.batch_size);
    if (refresh_reason.empty()) {
      refresh_reason = "challenge_refresh";
    }
    std::cout << "Refreshing challenge because " << refresh_reason << "\n";
  }

  std::cout << "Stopped.\n";
  return 0;
}

int RunOfflineBenchmark(const MinerOptions& options) {
  const Challenge challenge = MakeBenchmarkChallenge(options);
  const std::string payload_prefix = BuildPayloadPrefix(
      challenge.seed,
      challenge.round_id,
      challenge.visitor_id,
      challenge.challenge_id,
      challenge.session_salt);

  CudaBatchHasher hasher(options, challenge);
  std::cout << "Benchmark using " << hasher.DeviceInfo()
            << " batch_size=" << options.batch_size
            << " kernel_mode=" << (options.by_segment ? "segment" : "oneshot")
            << " precompute=" << (options.precompute_refs ? "true" : "false")
            << " memory_mb=" << challenge.memory_cost_mb
            << " time_cost=" << challenge.time_cost
            << " parallelism=" << challenge.parallelism
            << "\n";

  std::uint64_t total_hashes = 0;
  std::uint64_t completed_batches = 0;
  std::uint64_t next_nonce = options.nonce_start;
  const std::uint64_t max_batches = options.max_batches > 0 ? options.max_batches : 8;
  const auto start_time = std::chrono::steady_clock::now();
  auto last_report = start_time;

  for (std::uint64_t batch_index = 0; batch_index < max_batches; ++batch_index) {
    const auto batch_begin = std::chrono::steady_clock::now();
    std::vector<HashCandidate> results = hasher.HashBatch(payload_prefix, next_nonce, options.batch_size);
    const auto batch_end = std::chrono::steady_clock::now();

    if (options.verify_cpu && batch_index == 0 && !results.empty()) {
      const auto cpu_digest = ComputeCpuReference(challenge, results.front().nonce);
      if (cpu_digest != results.front().digest) {
        throw std::runtime_error(
            "CPU/GPU digest mismatch at nonce " + std::to_string(results.front().nonce) +
            " gpu=" + BytesToHex(results.front().digest) +
            " cpu=" + BytesToHex(cpu_digest));
      }
      std::cout << "CPU/GPU verification passed at nonce " << results.front().nonce << "\n";
    }

    total_hashes += results.size();
    completed_batches += 1;
    next_nonce += results.size();

    const auto now = std::chrono::steady_clock::now();
    if (now - last_report >= std::chrono::seconds(1)) {
      const double elapsed_seconds =
          std::chrono::duration<double>(now - start_time).count();
      const double batch_seconds =
          std::chrono::duration<double>(batch_end - batch_begin).count();
      const double rate = elapsed_seconds > 0.0 ? static_cast<double>(total_hashes) / elapsed_seconds : 0.0;
      std::cout << "Progress hashes=" << total_hashes
                << " elapsed_s=" << elapsed_seconds
                << " batch_s=" << batch_seconds
                << " rate_hps=" << FormatRate(rate)
                << " next_nonce=" << next_nonce << "\n";
      last_report = now;
    }
  }

  PrintSummary(total_hashes, start_time, completed_batches, options.batch_size);
  return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  try {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    std::vector<std::string> utf8_args;
    utf8_args.reserve(static_cast<std::size_t>(argc));
    std::vector<char*> utf8_argv;
    utf8_argv.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
      utf8_args.push_back(WideToUtf8(argv[i] ? std::wstring(argv[i]) : std::wstring()));
    }
    for (auto& arg : utf8_args) {
      utf8_argv.push_back(arg.data());
    }

    const MinerOptions options = ParseArguments(static_cast<int>(utf8_argv.size()), utf8_argv.data());
    if (options.list_devices) {
      ListDevices();
      return 0;
    }
    if (options.list_clash_groups) {
      ListClashGroups(options);
      return 0;
    }
    if (options.benchmark_only) {
      return RunOfflineBenchmark(options);
    }
    return RunMiner(options);
  } catch (const argon2::cuda::CudaException& error) {
    std::cerr << "CUDA error: " << error.what() << "\n";
    return 1;
  } catch (const std::exception& error) {
    std::cerr << "Error: " << error.what() << "\n";
    return 1;
  }
}
