#include "update.hpp"

#include "log.hpp"
#include "notify.hpp"
#include "settings.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")

namespace gyro4all::update {
namespace {

constexpr wchar_t kOld[] = L".g4a-old";      // a replaced file, deleted at the next start
constexpr wchar_t kStage[] = L"\\update";    // download and unpack folder, under the install folder
constexpr uint64_t kMaxZip = 64ull << 20;     // a release zip is ~3 MB
constexpr uint64_t kMaxJson = 4ull << 20;
constexpr DWORD kCheckDelayMs = 15000;       // after the game started: not during its loading

#ifdef _WIN64
constexpr char kAssetSuffix[] = ".zip";
#else
constexpr char kAssetSuffix[] = "-x86.zip";
#endif

// ---------------------------------------------------------------- state shared with the settings window

std::mutex g_mutex;
std::string g_state = "off", g_version, g_error, g_asset_url, g_asset_name, g_digest, g_sums_url;
bool g_busy = false;  // a check or an install runs

void set_state(const char* state, const std::string& error = {}) {
    std::lock_guard lock(g_mutex);
    g_state = state;
    g_error = error;
}

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), int(s.size()), nullptr, 0);
    std::wstring out(size_t(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), int(s.size()), out.data(), n);
    return out;
}

// ---------------------------------------------------------------- versions

// "v1.13.2" / "1.13.2" -> {1, 13, 2}; empty if it doesn't start with a number.
std::vector<int> parse_version(std::string v) {
    if (!v.empty() && (v[0] == 'v' || v[0] == 'V')) v.erase(0, 1);
    std::vector<int> out;
    size_t i = 0;
    while (i < v.size() && v[i] >= '0' && v[i] <= '9') {
        int n = 0;
        while (i < v.size() && v[i] >= '0' && v[i] <= '9') n = n * 10 + (v[i++] - '0');
        out.push_back(n);
        if (i < v.size() && v[i] == '.') ++i;
        else break;
    }
    return out;
}

bool newer(const std::string& candidate, const std::string& current) {
    std::vector<int> a = parse_version(candidate), b = parse_version(current);
    if (a.empty() || b.empty()) return false;
    const size_t n = std::max(a.size(), b.size());
    a.resize(n);
    b.resize(n);
    return a > b;
}

// ---------------------------------------------------------------- HTTPS (WinHTTP: the system's proxy and certificates)

struct Handle {
    HINTERNET h = nullptr;
    ~Handle() {
        if (h) WinHttpCloseHandle(h);
    }
};

// GET an https URL (redirects followed, never to http): into body, or into file. False with error set otherwise.
bool http_get(const std::wstring& url, std::string* body, HANDLE file, uint64_t max_bytes, const wchar_t* accept,
              std::string& error) {
    URL_COMPONENTS u{sizeof u};
    wchar_t host[256] = L"", path[2048] = L"";
    u.lpszHostName = host;
    u.dwHostNameLength = 256;
    u.lpszUrlPath = path;
    u.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &u) || u.nScheme != INTERNET_SCHEME_HTTPS) {
        error = "not an https address: " + narrow(url);
        return false;
    }
    const std::wstring agent = L"Gyro4All/" + widen(GYRO4ALL_VERSION);
    Handle session{WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                               WINHTTP_NO_PROXY_BYPASS, 0)};
    if (!session.h)  // before Windows 8.1
        session.h = WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                                WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h) {
        error = "WinHTTP unavailable (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    WinHttpSetTimeouts(session.h, 10000, 10000, 15000, 30000);
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
    protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(session.h, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof protocols)) {
        protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        WinHttpSetOption(session.h, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof protocols);
    }
#else
    WinHttpSetOption(session.h, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof protocols);
#endif
    Handle connection{WinHttpConnect(session.h, host, u.nPort, 0)};
    Handle request{connection.h ? WinHttpOpenRequest(connection.h, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                                     WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE)
                                : nullptr};
    if (!request.h) {
        error = "can't reach " + narrow(host) + " (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(request.h, WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof redirects);
    std::wstring headers;
    if (accept) headers = std::wstring(L"Accept: ") + accept + L"\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
    if (!WinHttpSendRequest(request.h, headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(),
                            headers.empty() ? 0 : DWORD(-1L), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.h, nullptr)) {
        error = "no answer from " + narrow(host) + " (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    DWORD status = 0, size = sizeof status;
    WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &status, &size, WINHTTP_NO_HEADER_INDEX);
    if (status != 200) {
        error = narrow(host) + " answered HTTP " + std::to_string(status);
        return false;
    }
    uint64_t total = 0;
    std::vector<char> buffer(64 * 1024);
    for (;;) {
        DWORD got = 0;
        if (!WinHttpReadData(request.h, buffer.data(), DWORD(buffer.size()), &got)) {
            error = "download from " + narrow(host) + " interrupted (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        if (!got) break;
        total += got;
        if (total > max_bytes) {
            error = "the answer from " + narrow(host) + " is too large";
            return false;
        }
        if (body) body->append(buffer.data(), got);
        DWORD written = 0;
        if (file && (!WriteFile(file, buffer.data(), got, &written, nullptr) || written != got)) {
            error = "can't write the download (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------- the release (GitHub's JSON, the few fields used)

// The JSON string value of "key" at or after `from` (within `end`), unescaped; empty for null or none.
std::string json_string(const std::string& s, const char* key, size_t from, size_t end, size_t* where = nullptr) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t at = s.find(needle, from);
    if (at == std::string::npos || at >= end) return {};
    at += needle.size();
    while (at < s.size() && (s[at] == ' ' || s[at] == '\t' || s[at] == '\r' || s[at] == '\n' || s[at] == ':')) ++at;
    if (where) *where = at;
    if (at >= s.size() || s[at] != '"') return {};
    std::string out;
    for (++at; at < s.size() && s[at] != '"'; ++at) {
        if (s[at] != '\\') {
            out += s[at];
            continue;
        }
        if (++at >= s.size()) break;
        switch (s[at]) {
        case 'n': out += '\n'; break;
        case 't': out += '\t'; break;
        case 'u': at += 4; out += '?'; break;  // not in the fields used
        default: out += s[at];
        }
    }
    return out;
}

struct Release {
    std::string version, asset_name, asset_url, digest, sums_url;
};

bool parse_release(const std::string& json, Release& r, std::string& error) {
    r.version = json_string(json, "tag_name", 0, json.size());
    if (parse_version(r.version).empty()) {
        error = "no release version in GitHub's answer";
        return false;
    }
    const size_t assets = json.find("\"assets\"");
    if (assets == std::string::npos) {
        error = "no files in the release";
        return false;
    }
    std::string v = r.version;
    if (!v.empty() && (v[0] == 'v' || v[0] == 'V')) v.erase(0, 1);
    const std::string wanted = "Gyro4All-v" + v + kAssetSuffix;
    // Each asset object ends with its browser_download_url; its name and digest come before it (after the previous
    // asset's url), and the asset's own name before its uploader's.
    size_t from = assets;
    for (;;) {
        size_t url_at = 0;
        const std::string url = json_string(json, "browser_download_url", from, json.size(), &url_at);
        if (url.empty()) break;
        const std::string name = json_string(json, "name", from, url_at);
        if (name == wanted) {
            r.asset_name = name;
            r.asset_url = url;
            const std::string digest = json_string(json, "digest", from, url_at);
            if (digest.rfind("sha256:", 0) == 0) r.digest = digest.substr(7);
        } else if (name == "SHA256SUMS.txt") {
            r.sums_url = url;
        }
        from = url_at + url.size();
    }
    if (r.asset_url.empty()) {
        error = "the release " + r.version + " has no " + wanted;
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- files

std::wstring self_path() {
    HMODULE self = nullptr;
    wchar_t buffer[MAX_PATH] = L"";
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(&self_path), &self))
        GetModuleFileNameW(self, buffer, MAX_PATH);
    return buffer;
}

bool ends_with(const std::wstring& s, const wchar_t* tail) {
    const size_t n = wcslen(tail);
    return s.size() >= n && _wcsicmp(s.c_str() + s.size() - n, tail) == 0;
}

// Every file under dir (relative paths, '\'), recursively.
void list_files(const std::wstring& dir, const std::wstring& rel, std::vector<std::wstring>& out) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\" + rel + L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) list_files(dir, rel + name + L"\\", out);
        else out.push_back(rel + name);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// dir and the folders above it, from the character at `from` on (the parts before exist).
void make_dirs(const std::wstring& dir, size_t from) {
    for (size_t p = dir.find(L'\\', from); p != std::wstring::npos; p = dir.find(L'\\', p + 1))
        CreateDirectoryW(dir.substr(0, p).c_str(), nullptr);
    CreateDirectoryW(dir.c_str(), nullptr);
}

// dir with everything in it: files first, then each folder after its contents (empty ones too).
void delete_tree(const std::wstring& dir) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name = fd.cFileName, path = dir + L"\\" + name;
            if (name == L"." || name == L"..") continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {  // a link: removed, never followed
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(path.c_str());
                else DeleteFileW(path.c_str());
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                delete_tree(path);
            } else {
                SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(path.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

// Text files (profiles, readme, licenses) compare without their CRs: the release zip and a deploy from a git checkout
// can differ in line ends only, which is no change (it backed up and replaced every profile once).
bool is_text(const std::wstring& path) {
    return ends_with(path, L".ini") || ends_with(path, L".md") || ends_with(path, L".txt");
}

std::string read_without_cr(const std::wstring& path, bool& ok) {
    std::string out;
    ok = false;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(f, &size) && size.QuadPart < (16 << 20)) {
        std::string data(size_t(size.QuadPart), '\0');
        DWORD got = 0;
        if (data.empty() || (ReadFile(f, data.data(), DWORD(data.size()), &got, nullptr) && got == data.size())) {
            out.reserve(data.size());
            for (char c : data)
                if (c != '\r') out += c;
            ok = true;
        }
    }
    CloseHandle(f);
    return out;
}

bool same_file(const std::wstring& a, const std::wstring& b) {
    if (is_text(a)) {
        bool ok_a = false, ok_b = false;
        const std::string ta = read_without_cr(a, ok_a), tb = read_without_cr(b, ok_b);
        return ok_a && ok_b && ta == tb;
    }
    HANDLE fa = CreateFileW(a.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (fa == INVALID_HANDLE_VALUE) return false;
    HANDLE fb = CreateFileW(b.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    bool same = false;
    if (fb != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sa{}, sb{};
        if (GetFileSizeEx(fa, &sa) && GetFileSizeEx(fb, &sb) && sa.QuadPart == sb.QuadPart) {
            std::vector<char> ba(64 * 1024), bb(64 * 1024);
            for (;;) {
                DWORD ra = 0, rb = 0;
                const bool read = ReadFile(fa, ba.data(), DWORD(ba.size()), &ra, nullptr) &&
                                  ReadFile(fb, bb.data(), DWORD(bb.size()), &rb, nullptr);
                if (!read || ra != rb || std::memcmp(ba.data(), bb.data(), ra) != 0) break;  // different
                if (!ra) {  // both ended together, equal throughout
                    same = true;
                    break;
                }
            }
        }
        CloseHandle(fb);
    }
    CloseHandle(fa);
    return same;
}

// SHA-256 of a file, lowercase hex; empty on failure.
std::string sha256(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string out;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0))) {
        std::vector<unsigned char> buffer(64 * 1024);
        DWORD got = 0;
        bool ok = true;
        while (ok && ReadFile(f, buffer.data(), DWORD(buffer.size()), &got, nullptr) && got)
            ok = BCRYPT_SUCCESS(BCryptHashData(hash, buffer.data(), got, 0));
        unsigned char digest[32];
        if (ok && BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof digest, 0))) {
            char hex[65];
            for (int i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
            out = hex;
        }
    }
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(f);
    return out;
}

// Windows' own tar.exe (Windows 10 1803 and later) unpacks zip files.
bool unzip(const std::wstring& zip, const std::wstring& dest, std::string& error) {
    wchar_t system[MAX_PATH] = L"";
    GetSystemDirectoryW(system, MAX_PATH);
    const std::wstring tar = std::wstring(system) + L"\\tar.exe";
    if (GetFileAttributesW(tar.c_str()) == INVALID_FILE_ATTRIBUTES) {
        error = "Windows' tar.exe is missing (Windows 10 1803 or later needed): install the zip by hand";
        return false;
    }
    std::wstring command = L"\"" + tar + L"\" -xf \"" + zip + L"\" -C \"" + dest + L"\"";
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(tar.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, dest.c_str(),
                        &si, &pi)) {
        error = "can't run tar.exe (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    DWORD code = 1;
    if (WaitForSingleObject(pi.hProcess, 120000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (code != 0) error = "unpacking the zip failed (tar.exe exit code " + std::to_string(code) + ")";
    return code == 0;
}

// ---------------------------------------------------------------- check and install (background threads)

void check() {
    std::string json, error;
    const std::string repo = settings::get_string(L"UpdateRepo", L"gfgerard/Gyro4All");
    const std::wstring url = L"https://api.github.com/repos/" + widen(repo) + L"/releases/latest";
    log("update: checking %s for a newer release than %s", narrow(url).c_str(), GYRO4ALL_VERSION);
    Release r;
    if (!http_get(url, &json, nullptr, kMaxJson, L"application/vnd.github+json", error) || !parse_release(json, r, error)) {
        log("update: check failed: %s", error.c_str());
        set_state("failed", "check: " + error);
        return;
    }
    if (!newer(r.version, GYRO4ALL_VERSION)) {
        log("update: %s is the latest release: up to date", r.version.c_str());
        {
            std::lock_guard lock(g_mutex);
            g_version = r.version;
        }
        set_state("uptodate");
        return;
    }
    {
        std::lock_guard lock(g_mutex);
        g_version = r.version;
        g_asset_name = r.asset_name;
        g_asset_url = r.asset_url;
        g_digest = r.digest;
        g_sums_url = r.sums_url;
    }
    set_state("available");
    const bool skipped = settings::get_string(L"UpdateSkipVersion") == r.version;
    log("update: %s is available (this is %s)%s", r.version.c_str(), GYRO4ALL_VERSION,
        skipped ? "; skipped (UpdateSkipVersion), no notice" : "");
    if (!skipped)
        notify::show(L"Gyro4All " + widen(r.version) + L" is available.\nTo update: F10, then the cog (Gyro4All "
                     L"settings), Update.", 10);
}

// The expected SHA-256 of the zip: GitHub's digest, else the release's SHA256SUMS.txt.
std::string expected_digest(const std::string& digest, const std::string& sums_url, const std::string& name,
                            std::string& error) {
    if (!digest.empty()) return digest;
    std::string sums;
    if (sums_url.empty() || !http_get(widen(sums_url), &sums, nullptr, 1 << 20, nullptr, error)) {
        if (error.empty()) error = "the release publishes no checksum for " + name;
        return {};
    }
    for (size_t at = 0; at < sums.size();) {
        size_t end = sums.find('\n', at);
        if (end == std::string::npos) end = sums.size();
        std::string line = sums.substr(at, end - at);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t gap = line.find("  ");
        if (gap == 64 && line.substr(gap + 2) == name) return line.substr(0, 64);
        at = end + 1;
    }
    error = "SHA256SUMS.txt has no line for " + name;
    return {};
}

struct Move {
    std::wstring target;
    bool had_old = false;
};

void install() {
    std::string version, url, name, digest, sums_url, error;
    {
        std::lock_guard lock(g_mutex);
        version = g_version;
        url = g_asset_url;
        name = g_asset_name;
        digest = g_digest;
        sums_url = g_sums_url;
    }
    const std::wstring install_dir = settings::install_dir();
    const std::wstring stage = install_dir + kStage;
    const std::wstring files = stage + L"\\files";
    const std::wstring zip = stage + L"\\" + widen(name);
    auto fail = [&](const std::string& why) {
        log("update: install failed: %s", why.c_str());
        set_state("failed", why);
        delete_tree(stage);
    };
    log("update: downloading %s", url.c_str());
    delete_tree(stage);
    if (!CreateDirectoryW(stage.c_str(), nullptr) || !CreateDirectoryW(files.c_str(), nullptr))
        return fail("can't write to " + narrow(install_dir) + " (a read-only game folder?): update by hand");
    const std::string want = expected_digest(digest, sums_url, name, error);
    if (want.empty()) return fail(error);
    HANDLE f = CreateFileW(zip.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return fail("can't create " + narrow(zip));
    const bool downloaded = http_get(widen(url), nullptr, f, kMaxZip, nullptr, error);
    CloseHandle(f);
    if (!downloaded) return fail(error);
    const std::string got = sha256(zip);
    if (got.empty() || _stricmp(got.c_str(), want.c_str()) != 0)
        return fail("the download doesn't match its checksum (expected " + want + ", got " + got + "): nothing replaced");
    if (!unzip(zip, files, error)) return fail(error);

    // The release's layout: <proxy dll> next to the game, Gyro4All\... -> this install's Gyro4All folder.
    std::vector<std::wstring> list;
    list_files(files, L"", list);
    const std::wstring proxy = self_path();
    const bool layout = std::any_of(list.begin(), list.end(), [](const std::wstring& f) { return _wcsicmp(f.c_str(), L"winmm.dll") == 0; }) &&
                        std::any_of(list.begin(), list.end(), [](const std::wstring& f) { return _wcsicmp(f.c_str(), L"Gyro4All\\gyrolib.dll") == 0; });
    if (!layout || proxy.empty()) return fail("the zip doesn't have the release layout (winmm.dll, Gyro4All\\gyrolib.dll)");

    std::vector<Move> moves;
    int replaced = 0, backed_up = 0;
    const std::wstring backup_dir = install_dir + L"\\profiles\\backup-v" + widen(GYRO4ALL_VERSION);
    auto rollback = [&]() {
        for (auto it = moves.rbegin(); it != moves.rend(); ++it) {
            DeleteFileW(it->target.c_str());
            if (it->had_old) MoveFileExW((it->target + kOld).c_str(), it->target.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
    };
    for (const std::wstring& rel : list) {
        std::wstring target;
        if (_wcsicmp(rel.c_str(), L"winmm.dll") == 0) target = proxy;  // whatever name the proxy runs under
        else if (_wcsnicmp(rel.c_str(), L"Gyro4All\\", 9) == 0) target = install_dir + L"\\" + rel.substr(9);
        else continue;
        const std::wstring leaf = target.substr(target.find_last_of(L'\\') + 1);
        if (_wcsicmp(leaf.c_str(), L"Gyro4All.ini") == 0 || _wcsicmp(leaf.c_str(), L"gyrolib.ini") == 0) continue;
        const std::wstring source = files + L"\\" + rel;
        const bool exists = GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES;
        if (exists && same_file(source, target)) continue;
        // A shipped profile the player changed (or a camera the probe added): kept in profiles\backup-v<old>\.
        if (exists && _wcsnicmp(rel.c_str(), L"Gyro4All\\profiles\\", 18) == 0 && rel.find(L'\\', 18) == std::wstring::npos) {
            CreateDirectoryW(backup_dir.c_str(), nullptr);
            if (CopyFileW(target.c_str(), (backup_dir + L"\\" + leaf).c_str(), FALSE)) ++backed_up;
        }
        // Folders the release adds (readme\docs); the proxy's own folder exists.
        if (target != proxy) make_dirs(target.substr(0, target.find_last_of(L'\\')), install_dir.size() + 1);
        Move m{target, exists};
        // A loaded DLL can't be overwritten or deleted, but it can be renamed: the old file goes aside first.
        if (exists && !MoveFileExW(target.c_str(), (target + kOld).c_str(), MOVEFILE_REPLACE_EXISTING)) {
            const DWORD e = GetLastError();
            rollback();
            return fail("can't replace " + narrow(target) + " (error " + std::to_string(e) + "): nothing changed");
        }
        if (!MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
            const DWORD e = GetLastError();
            if (exists) MoveFileExW((target + kOld).c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING);
            rollback();
            return fail("can't write " + narrow(target) + " (error " + std::to_string(e) + "): nothing changed");
        }
        moves.push_back(m);
        ++replaced;
    }
    delete_tree(stage);
    // The set-aside files nothing has open go now; the DLLs in use stay until the next start (clean_up).
    int waiting = 0;
    for (const Move& m : moves)
        if (m.had_old && !DeleteFileW((m.target + kOld).c_str())) ++waiting;
    log("update: %s installed (%d files replaced, %d changed profiles kept in %s; %d files in use deleted at the next "
        "start): restart the game to use it",
        version.c_str(), replaced, backed_up, backed_up ? narrow(backup_dir).c_str() : "-", waiting);
    set_state("installed");
    notify::show(L"Gyro4All " + widen(version) + L" is installed.\nRestart the game to use it.", 10);
}

DWORD WINAPI check_thread(void* delay) {
    if (delay) Sleep(kCheckDelayMs);
    check();
    std::lock_guard lock(g_mutex);
    g_busy = false;
    return 0;
}

DWORD WINAPI install_thread(void*) {
    install();
    std::lock_guard lock(g_mutex);
    g_busy = false;
    return 0;
}

bool run(LPTHREAD_START_ROUTINE fn, void* arg, const char* state) {
    {
        std::lock_guard lock(g_mutex);
        if (g_busy) return false;
        g_busy = true;
        g_state = state;
        g_error.clear();
    }
    if (HANDLE t = CreateThread(nullptr, 0, fn, arg, 0, nullptr)) {
        CloseHandle(t);
        return true;
    }
    std::lock_guard lock(g_mutex);
    g_busy = false;
    g_state = "failed";
    g_error = "can't start a thread";
    return false;
}

// What a previous update left: the replaced files (in use then, free now) and its download folder.
void clean_up() {
    const std::wstring install_dir = settings::install_dir(), proxy = self_path();
    int removed = 0;
    if (!proxy.empty() && DeleteFileW((proxy + kOld).c_str())) ++removed;
    std::vector<std::wstring> list;
    list_files(install_dir, L"", list);
    for (const std::wstring& rel : list)
        if (ends_with(rel, kOld) && DeleteFileW((install_dir + L"\\" + rel).c_str())) ++removed;
    if (GetFileAttributesW((install_dir + kStage).c_str()) != INVALID_FILE_ATTRIBUTES) delete_tree(install_dir + kStage);
    if (removed) log("update: removed %d files the last update replaced", removed);
}

}  // namespace

void start() {
    clean_up();
    if (settings::get(L"UpdateCheck", 1) == 0) {
        log("update: UpdateCheck=0: no check for new releases");
        set_state("off");
        return;
    }
    run(&check_thread, reinterpret_cast<void*>(1), "checking");
}

bool is_key(const char* key) { return key && std::strncmp(key, "Update.", 7) == 0; }

bool panel_get(const char* key, std::string& out) {
    std::lock_guard lock(g_mutex);
    if (std::strcmp(key, "Update.State") == 0) out = g_state;
    else if (std::strcmp(key, "Update.Version") == 0) out = g_version;
    else if (std::strcmp(key, "Update.Current") == 0) out = "v" GYRO4ALL_VERSION;
    else if (std::strcmp(key, "Update.Error") == 0) out = g_error;
    else return false;
    return !out.empty();
}

void panel_set(const char* key, const char* value) {
    if (!value || std::strcmp(value, "1") != 0) return;
    std::string state, version;
    {
        std::lock_guard lock(g_mutex);
        state = g_state;
        version = g_version;
    }
    if (std::strcmp(key, "Update.Install") == 0 && (state == "available" || (state == "failed" && !version.empty()))) {
        log("update: the player asked to install %s", version.c_str());
        run(&install_thread, nullptr, "installing");
    } else if (std::strcmp(key, "Update.Skip") == 0 && state == "available") {
        settings::set_string(L"UpdateSkipVersion", widen(version).c_str());
        log("update: %s skipped (UpdateSkipVersion): no notice for it again", version.c_str());
    } else if (std::strcmp(key, "Update.Retry") == 0) {
        run(&check_thread, nullptr, "checking");
    }
}

}  // namespace gyro4all::update
