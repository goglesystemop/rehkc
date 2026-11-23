// AnkaRe / REHKC Reviewed Interactive x64dbg GUI IPC Plugin (v1)
// Official x64dbg Plugin SDK only. Authenticated User-SID-DACL Named Pipe IPC.
// No open TCP/HTTP port, no arbitrary DbgCmdExec, no arbitrary PID attach, no memory writes.

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <sddl.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include <atomic>
#include <mutex>

#include "_plugins.h"
#include "bridgemain.h"

#pragma comment(lib, "x64dbg.lib")
#pragma comment(lib, "x64bridge.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "bcrypt.lib")

#define PLUGIN_NAME "rea_x64dbg_gui_ipc"
#define PLUGIN_VERSION 1

namespace {

struct PluginConfig {
    bool valid = false;
    std::string pipe_name;
    std::string session_secret;
    std::string session_token;
    std::string allowed_sid;
    DWORD allowed_session_id = 1;
    std::string owned_fixture_path;
    std::string owned_fixture_sha256;
};

PluginConfig g_cfg;
int g_plugin_handle = -1;
HWND g_hwnd_dlg = NULL;
HANDLE g_pipe_thread = NULL;
HANDLE g_pause_event = NULL;
std::atomic<bool> g_stop(false);
std::atomic<bool> g_running_thread(false);

std::mutex g_state_mu;
uint64_t g_pause_seq = 0;
std::string g_last_event = "idle";
uint64_t g_last_bp_addr = 0;
DWORD g_debuggee_pid = 0;
uint64_t g_debuggee_created_ft = 0;
std::string g_debuggee_path;
uint64_t g_module_base = 0;
uint32_t g_last_exception_code = 0;
std::string g_plugin_sha256;
std::string g_plugin_path;
std::string g_debugger_exe_path;
uint64_t g_debugger_created_ft = 0;
std::string g_debugger_sid;
DWORD g_debugger_session_id = 0;

bool constant_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    sprintf(buf, "\\u%04x", (unsigned int)c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    return out;
}

std::string hex_u64(uint64_t v) {
    char buf[32];
    sprintf(buf, "0x%llx", (unsigned long long)v);
    return std::string(buf);
}

bool compute_file_sha256(const std::string& path, std::string& out_hex) {
    HANDLE hFile = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        DWORD obj_len = 0, cb = 0;
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0) == 0) {
            std::vector<unsigned char> obj(obj_len);
            if (BCryptCreateHash(hAlg, &hHash, obj.data(), obj_len, NULL, 0, 0) == 0) {
                std::vector<unsigned char> buf(65536);
                DWORD read_bytes = 0;
                bool read_ok = true;
                while (ReadFile(hFile, buf.data(), (DWORD)buf.size(), &read_bytes, NULL)) {
                    if (read_bytes == 0) break;
                    if (BCryptHashData(hHash, buf.data(), read_bytes, 0) != 0) {
                        read_ok = false;
                        break;
                    }
                }
                if (read_ok) {
                    unsigned char digest[32];
                    if (BCryptFinishHash(hHash, digest, 32, 0) == 0) {
                        char hex[65];
                        for (int i = 0; i < 32; ++i) sprintf(hex + i * 2, "%02x", digest[i]);
                        hex[64] = '\0';
                        out_hex = hex;
                        ok = true;
                    }
                }
                BCryptDestroyHash(hHash);
            }
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    CloseHandle(hFile);
    return ok;
}

uint64_t get_process_created_ft(HANDLE hProc) {
    FILETIME cr, ex, kr, us;
    if (!GetProcessTimes(hProc, &cr, &ex, &kr, &us)) return 0;
    ULARGE_INTEGER u;
    u.LowPart = cr.dwLowDateTime;
    u.HighPart = cr.dwHighDateTime;
    return u.QuadPart;
}

std::string get_process_image_path(HANDLE hProc) {
    char buf[1024];
    DWORD sz = sizeof(buf);
    if (QueryFullProcessImageNameA(hProc, 0, buf, &sz)) {
        return std::string(buf, sz);
    }
    return "";
}

std::string get_current_user_sid() {
    HANDLE hTok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return "";
    DWORD needed = 0;
    GetTokenInformation(hTok, TokenUser, NULL, 0, &needed);
    std::string res;
    if (needed > 0) {
        std::vector<unsigned char> buf(needed);
        if (GetTokenInformation(hTok, TokenUser, buf.data(), needed, &needed)) {
            TOKEN_USER* tu = (TOKEN_USER*)buf.data();
            LPSTR sid_str = NULL;
            if (ConvertSidToStringSidA(tu->User.Sid, &sid_str) && sid_str) {
                res = sid_str;
                LocalFree(sid_str);
            }
        }
    }
    CloseHandle(hTok);
    return res;
}

// Strict flat JSON extractor (top-level key-value pairs only: string, uint64, int).
bool json_find_key_value(const std::string& json, const std::string& key, size_t& val_pos) {
    std::string needle = "\"" + key + "\"";
    size_t pos = 0;
    bool in_str = false;
    int depth = 0;
    while (pos < json.size()) {
        char c = json[pos];
        if (in_str) {
            if (c == '\\' && pos + 1 < json.size()) { pos += 2; continue; }
            if (c == '"') in_str = false;
            pos++;
            continue;
        }
        if (c == '{') { depth++; pos++; continue; }
        if (c == '}') { depth--; pos++; continue; }
        if (c == '"') {
            if (depth == 1 && json.compare(pos, needle.size(), needle) == 0) {
                size_t p = pos + needle.size();
                while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) p++;
                if (p < json.size() && json[p] == ':') {
                    p++;
                    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) p++;
                    val_pos = p;
                    return true;
                }
            }
            in_str = true;
            pos++;
            continue;
        }
        pos++;
    }
    return false;
}

bool json_get_string(const std::string& json, const std::string& key, std::string& out) {
    size_t p = 0;
    if (!json_find_key_value(json, key, p)) return false;
    if (p >= json.size() || json[p] != '"') return false;
    p++;
    std::string res;
    while (p < json.size()) {
        char c = json[p++];
        if (c == '"') { out = res; return true; }
        if (c == '\\' && p < json.size()) {
            char e = json[p++];
            switch (e) {
                case '"': res.push_back('"'); break;
                case '\\': res.push_back('\\'); break;
                case '/': res.push_back('/'); break;
                case 'n': res.push_back('\n'); break;
                case 'r': res.push_back('\r'); break;
                case 't': res.push_back('\t'); break;
                default: res.push_back(e); break;
            }
        } else {
            res.push_back(c);
        }
    }
    return false;
}

bool json_get_u64(const std::string& json, const std::string& key, uint64_t& out) {
    size_t p = 0;
    if (!json_find_key_value(json, key, p)) return false;
    if (p >= json.size()) return false;
    if (json[p] == '"') {
        std::string s;
        if (!json_get_string(json, key, s) || s.empty()) return false;
        char* endp = NULL;
        unsigned long long v = _strtoui64(s.c_str(), &endp, 0);
        if (!endp || *endp != '\0') return false;
        out = (uint64_t)v;
        return true;
    }
    if (json[p] < '0' || json[p] > '9') return false;
    char* endp = NULL;
    unsigned long long v = _strtoui64(json.c_str() + p, &endp, 10);
    if (!endp || endp == json.c_str() + p) return false;
    out = (uint64_t)v;
    return true;
}

bool is_safe_token(const std::string& s, size_t min_len, size_t max_len) {
    if (s.size() < min_len || s.size() > max_len) return false;
    for (unsigned char c : s) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

bool load_config_file() {
    char cfg_path[1024];
    DWORD n = GetEnvironmentVariableA("REA_X64DBG_GUI_CFG", cfg_path, sizeof(cfg_path));
    if (n == 0 || n >= sizeof(cfg_path)) return false;
    HANDLE h = CreateFileA(cfg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD sz = GetFileSize(h, NULL);
    if (sz == INVALID_FILE_SIZE || sz == 0 || sz > 32768) {
        CloseHandle(h);
        return false;
    }
    std::string raw(sz, '\0');
    DWORD rd = 0;
    BOOL ok = ReadFile(h, &raw[0], sz, &rd, NULL);
    CloseHandle(h);
    if (!ok || rd != sz) return false;

    PluginConfig c;
    uint64_t sid_num = 0;
    if (!json_get_string(raw, "pipe_name", c.pipe_name)) return false;
    if (!json_get_string(raw, "session_secret", c.session_secret)) return false;
    if (!json_get_string(raw, "session_token", c.session_token)) return false;
    if (!json_get_string(raw, "allowed_sid", c.allowed_sid)) return false;
    if (!json_get_u64(raw, "allowed_session_id", sid_num)) return false;
    if (!json_get_string(raw, "owned_fixture_path", c.owned_fixture_path)) return false;
    if (!json_get_string(raw, "owned_fixture_sha256", c.owned_fixture_sha256)) return false;

    if (c.pipe_name.rfind("\\\\.\\pipe\\REA-X64DBG-GUI-", 0) != 0) return false;
    if (c.session_secret.size() != 64 || !is_safe_token(c.session_secret, 64, 64)) return false;
    if (!is_safe_token(c.session_token, 8, 64)) return false;
    if (sid_num == 0 || sid_num > 65535) return false;
    if (c.owned_fixture_sha256.size() != 64) return false;
    if (c.owned_fixture_path.find('"') != std::string::npos || c.owned_fixture_path.find('\n') != std::string::npos) return false;

    c.allowed_session_id = (DWORD)sid_num;
    c.valid = true;
    g_cfg = c;
    return true;
}

HWND current_hwnd() {
    HWND h = GuiGetWindowHandle();
    if (h && IsWindow(h)) return h;
    if (g_hwnd_dlg && IsWindow(g_hwnd_dlg)) return g_hwnd_dlg;
    return NULL;
}

std::string build_attestation_json() {
    HWND hwnd = current_hwnd();
    char title[512] = {0};
    BOOL visible = FALSE;
    RECT rc = {0, 0, 0, 0};
    if (hwnd) {
        GetWindowTextA(hwnd, title, sizeof(title) - 1);
        visible = IsWindowVisible(hwnd);
        GetWindowRect(hwnd, &rc);
    }

    bool debugging = DbgIsDebugging();
    bool running = debugging ? DbgIsRunning() : false;
    uint64_t mod_base = 0;
    if (debugging) {
        mod_base = (uint64_t)DbgValFromString("mod.main()");
    }

    uint64_t pause_seq = 0;
    std::string last_ev;
    uint64_t last_bp = 0;
    DWORD dbgee_pid = 0;
    uint64_t dbgee_ft = 0;
    std::string dbgee_path;
    uint64_t saved_base = 0;
    uint32_t last_exc = 0;
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        pause_seq = g_pause_seq;
        last_ev = g_last_event;
        last_bp = g_last_bp_addr;
        dbgee_pid = g_debuggee_pid;
        dbgee_ft = g_debuggee_created_ft;
        dbgee_path = g_debuggee_path;
        saved_base = g_module_base;
        last_exc = g_last_exception_code;
    }
    if (mod_base == 0) mod_base = saved_base;

    char buf[4096];
    snprintf(buf, sizeof(buf),
        "\"debugger\":{\"pid\":%lu,\"created_filetime\":%llu,\"session_id\":%lu,\"user_sid\":\"%s\","
        "\"exe_path\":\"%s\",\"plugin_path\":\"%s\",\"plugin_sha256\":\"%s\","
        "\"hwnd\":%llu,\"window_title\":\"%s\",\"window_visible\":%s,"
        "\"window_rect\":[%ld,%ld,%ld,%ld]},"
        "\"debuggee\":{\"is_debugging\":%s,\"is_running\":%s,\"pid\":%lu,\"created_filetime\":%llu,"
        "\"exe_path\":\"%s\",\"module_base\":\"%s\",\"last_event\":\"%s\","
        "\"pause_seq\":%llu,\"last_bp_addr\":\"%s\",\"last_exception_code\":%u}",
        (unsigned long)GetCurrentProcessId(),
        (unsigned long long)g_debugger_created_ft,
        (unsigned long)g_debugger_session_id,
        json_escape(g_debugger_sid).c_str(),
        json_escape(g_debugger_exe_path).c_str(),
        json_escape(g_plugin_path).c_str(),
        json_escape(g_plugin_sha256).c_str(),
        (unsigned long long)(uintptr_t)hwnd,
        json_escape(title).c_str(),
        visible ? "true" : "false",
        rc.left, rc.top, rc.right, rc.bottom,
        debugging ? "true" : "false",
        running ? "true" : "false",
        (unsigned long)dbgee_pid,
        (unsigned long long)dbgee_ft,
        json_escape(dbgee_path).c_str(),
        hex_u64(mod_base).c_str(),
        json_escape(last_ev).c_str(),
        (unsigned long long)pause_seq,
        hex_u64(last_bp).c_str(),
        (unsigned int)last_exc
    );
    return std::string(buf);
}

std::string make_reply(bool ok, const std::string& nonce, const std::string& op,
                       const std::string& data_json, const std::string& err = "") {
    std::string out = "{\"schema\":\"rea.x64dbg-gui-ipc/1\",\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"nonce\":\"" + json_escape(nonce) + "\"";
    out += ",\"op\":\"" + json_escape(op) + "\"";
    out += ",\"session_token\":\"" + json_escape(g_cfg.session_token) + "\"";
    out += "," + build_attestation_json();
    if (!err.empty()) {
        out += ",\"error\":\"" + json_escape(err) + "\"";
    }
    out += ",\"data\":" + (data_json.empty() ? "{}" : data_json) + "}";
    return out;
}

bool wait_for_pause_after(uint64_t old_seq, DWORD timeout_ms) {
    DWORD start = GetTickCount();
    while ((GetTickCount() - start) < timeout_ms) {
        if (g_stop.load()) return false;
        uint64_t cur_seq = 0;
        {
            std::lock_guard<std::mutex> lk(g_state_mu);
            cur_seq = g_pause_seq;
        }
        if (cur_seq > old_seq && (!DbgIsDebugging() || !DbgIsRunning())) {
            return true;
        }
        WaitForSingleObject(g_pause_event, 50);
    }
    return false;
}

bool wait_for_paused_state(DWORD timeout_ms) {
    DWORD start = GetTickCount();
    while ((GetTickCount() - start) < timeout_ms) {
        if (g_stop.load()) return false;
        if (DbgIsDebugging() && !DbgIsRunning()) return true;
        WaitForSingleObject(g_pause_event, 50);
    }
    return false;
}

std::string read_registers_json() {
    static const char* REGS[] = {
        "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx",
        "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eflags"
    };
    std::string s = "{\"registers\":{";
    for (size_t i = 0; i < sizeof(REGS) / sizeof(REGS[0]); ++i) {
        if (i) s += ",";
        uint64_t v = (uint64_t)DbgValFromString(REGS[i]);
        s += "\"" + std::string(REGS[i]) + "\":\"" + hex_u64(v) + "\"";
    }
    uint64_t tid = (uint64_t)DbgValFromString("tid()");
    uint64_t mod_base = (uint64_t)DbgValFromString("mod.main()");
    char tail[256];
    snprintf(tail, sizeof(tail), "},\"tid\":%llu,\"module_base\":\"%s\"}",
             (unsigned long long)tid, hex_u64(mod_base).c_str());
    s += tail;
    return s;
}

bool resolve_target_address(const std::string& req, uint64_t& out_addr, std::string& err) {
    uint64_t addr = 0;
    uint64_t rva = 0;
    bool has_addr = json_get_u64(req, "address", addr);
    bool has_rva = json_get_u64(req, "rva", rva);
    if (has_addr && has_rva) {
        err = "Specify either address or rva, not both";
        return false;
    }
    if (has_addr) {
        if (addr == 0) { err = "Address must be non-zero"; return false; }
        out_addr = addr;
        return true;
    }
    if (has_rva) {
        if (rva >= 0x10000000ULL) { err = "RVA out of bounded range"; return false; }
        uint64_t base = (uint64_t)DbgValFromString("mod.main()");
        if (base == 0) {
            std::lock_guard<std::mutex> lk(g_state_mu);
            base = g_module_base;
        }
        if (base == 0) { err = "Module base unavailable"; return false; }
        out_addr = base + rva;
        return true;
    }
    err = "Missing address or rva";
    return false;
}

std::string handle_request(const std::string& req, bool& should_exit_gui) {
    should_exit_gui = false;
    std::string secret, nonce, op;
    if (!json_get_string(req, "secret", secret) || !json_get_string(req, "nonce", nonce) || !json_get_string(req, "op", op)) {
        return make_reply(false, "", "", "{}", "Malformed IPC request");
    }
    if (!is_safe_token(nonce, 8, 128)) {
        return make_reply(false, "", op, "{}", "Invalid nonce");
    }
    if (!constant_time_eq(secret, g_cfg.session_secret)) {
        return make_reply(false, nonce, op, "{}", "Unauthorized IPC secret");
    }

    if (op == "status") {
        std::string extra = "{\"state\":\"";
        extra += !DbgIsDebugging() ? "idle" : (DbgIsRunning() ? "running" : "paused");
        extra += "\"}";
        return make_reply(true, nonce, op, extra);
    }

    if (op == "load_fixture") {
        if (DbgIsDebugging()) {
            return make_reply(false, nonce, op, "{}", "Debugger already has an active debuggee");
        }
        std::string actual_sha;
        if (!compute_file_sha256(g_cfg.owned_fixture_path, actual_sha)) {
            return make_reply(false, nonce, op, "{}", "Owned fixture unreadable");
        }
        if (!constant_time_eq(actual_sha, g_cfg.owned_fixture_sha256)) {
            return make_reply(false, nonce, op, "{}", "Owned fixture SHA256 mismatch before load");
        }
        uint64_t timeout_ms = 12000;
        json_get_u64(req, "timeout_ms", timeout_ms);
        if (timeout_ms < 1000) timeout_ms = 1000;
        if (timeout_ms > 20000) timeout_ms = 20000;

        uint64_t old_seq = 0;
        {
            std::lock_guard<std::mutex> lk(g_state_mu);
            old_seq = g_pause_seq;
            g_last_bp_addr = 0;
            g_last_exception_code = 0;
        }
        std::string cmd = "init \"" + g_cfg.owned_fixture_path + "\"";
        if (!DbgCmdExec(cmd.c_str())) {
            return make_reply(false, nonce, op, "{}", "DbgCmdExec(init) failed");
        }
        if (!wait_for_paused_state((DWORD)timeout_ms)) {
            return make_reply(false, nonce, op, "{}", "Timed out waiting for owned fixture initial pause");
        }
        // Small settle to ensure CB_CREATEPROCESS populated module_base
        Sleep(150);
        uint64_t rip = (uint64_t)DbgValFromString("rip");
        uint64_t base = (uint64_t)DbgValFromString("mod.main()");
        char buf[512];
        snprintf(buf, sizeof(buf),
            "{\"fixture_path\":\"%s\",\"fixture_sha256\":\"%s\",\"module_base\":\"%s\",\"entry_rip\":\"%s\",\"old_pause_seq\":%llu}",
            json_escape(g_cfg.owned_fixture_path).c_str(),
            json_escape(actual_sha).c_str(),
            hex_u64(base).c_str(),
            hex_u64(rip).c_str(),
            (unsigned long long)old_seq);
        return make_reply(true, nonce, op, buf);
    }

    if (op == "pause") {
        if (!DbgIsDebugging()) return make_reply(false, nonce, op, "{}", "Not debugging");
        if (DbgIsRunning()) {
            DbgCmdExec("pause");
            if (!wait_for_paused_state(5000)) {
                return make_reply(false, nonce, op, "{}", "Timed out waiting for pause");
            }
        }
        return make_reply(true, nonce, op, read_registers_json());
    }

    if (op == "set_breakpoint" || op == "remove_breakpoint") {
        if (!DbgIsDebugging() || DbgIsRunning()) {
            return make_reply(false, nonce, op, "{}", "Debuggee must be paused to modify breakpoints");
        }
        uint64_t addr = 0;
        std::string err;
        if (!resolve_target_address(req, addr, err)) {
            return make_reply(false, nonce, op, "{}", err);
        }
        char cmd[64];
        bool is_set = (op == "set_breakpoint");
        snprintf(cmd, sizeof(cmd), "%s %llx", (is_set ? "bpx" : "bc"), (unsigned long long)addr);
        if (!DbgCmdExec(cmd)) {
            return make_reply(false, nonce, op, "{}", "Breakpoint command failed");
        }
        DWORD start = GetTickCount();
        bool confirmed = false;
        while ((GetTickCount() - start) < 4000) {
            BPXTYPE bt = DbgGetBpxTypeAt((duint)addr);
            if (is_set ? ((bt & bp_normal) != 0) : ((bt & bp_normal) == 0)) {
                confirmed = true;
                break;
            }
            Sleep(30);
        }
        if (!confirmed) {
            return make_reply(false, nonce, op, "{}", is_set ? "Breakpoint not confirmed active" : "Breakpoint removal not confirmed");
        }
        uint64_t base = (uint64_t)DbgValFromString("mod.main()");
        char buf[256];
        snprintf(buf, sizeof(buf), "{\"address\":\"%s\",\"module_base\":\"%s\",\"confirmed\":true}",
                 hex_u64(addr).c_str(), hex_u64(base).c_str());
        return make_reply(true, nonce, op, buf);
    }

    if (op == "step_into" || op == "step_over") {
        if (!DbgIsDebugging() || DbgIsRunning()) {
            return make_reply(false, nonce, op, "{}", "Debuggee must be paused to step");
        }
        uint64_t before_rip = (uint64_t)DbgValFromString("rip");
        uint64_t old_seq = 0;
        {
            std::lock_guard<std::mutex> lk(g_state_mu);
            old_seq = g_pause_seq;
        }
        const char* cmd = (op == "step_into") ? "sti" : "sto";
        if (!DbgCmdExec(cmd)) {
            return make_reply(false, nonce, op, "{}", "Step command failed");
        }
        if (!wait_for_pause_after(old_seq, 6000)) {
            return make_reply(false, nonce, op, "{}", "Timed out waiting for step completion");
        }
        uint64_t after_rip = (uint64_t)DbgValFromString("rip");
        uint64_t eflags = (uint64_t)DbgValFromString("eflags");
        uint64_t tid = (uint64_t)DbgValFromString("tid()");
        BASIC_INSTRUCTION_INFO bi;
        memset(&bi, 0, sizeof(bi));
        DbgDisasmFastAt((duint)after_rip, &bi);
        char buf[1024];
        snprintf(buf, sizeof(buf),
            "{\"mode\":\"%s\",\"before_rip\":\"%s\",\"after_rip\":\"%s\",\"eflags\":\"%s\",\"tid\":%llu,\"next_instruction\":\"%s\"}",
            (op == "step_into" ? "into" : "over"),
            hex_u64(before_rip).c_str(),
            hex_u64(after_rip).c_str(),
            hex_u64(eflags).c_str(),
            (unsigned long long)tid,
            json_escape(bi.instruction).c_str());
        return make_reply(true, nonce, op, buf);
    }

    if (op == "continue") {
        if (!DbgIsDebugging() || DbgIsRunning()) {
            return make_reply(false, nonce, op, "{}", "Debuggee must be paused to continue");
        }
        uint64_t timeout_ms = 5000;
        json_get_u64(req, "timeout_ms", timeout_ms);
        if (timeout_ms < 200) timeout_ms = 200;
        if (timeout_ms > 15000) timeout_ms = 15000;
        uint64_t before_rip = (uint64_t)DbgValFromString("rip");
        uint64_t old_seq = 0;
        {
            std::lock_guard<std::mutex> lk(g_state_mu);
            old_seq = g_pause_seq;
        }
        if (!DbgCmdExec("run")) {
            return make_reply(false, nonce, op, "{}", "Continue command failed");
        }
        bool paused = wait_for_pause_after(old_seq, (DWORD)timeout_ms);
        uint64_t after_rip = (DbgIsDebugging() && !DbgIsRunning()) ? (uint64_t)DbgValFromString("rip") : 0;
        char buf[512];
        snprintf(buf, sizeof(buf),
            "{\"before_rip\":\"%s\",\"after_rip\":\"%s\",\"paused_within_timeout\":%s,\"is_debugging\":%s,\"is_running\":%s}",
            hex_u64(before_rip).c_str(),
            hex_u64(after_rip).c_str(),
            paused ? "true" : "false",
            DbgIsDebugging() ? "true" : "false",
            (DbgIsDebugging() && DbgIsRunning()) ? "true" : "false");
        return make_reply(true, nonce, op, buf);
    }

    if (op == "read_registers") {
        if (!DbgIsDebugging() || DbgIsRunning()) {
            return make_reply(false, nonce, op, "{}", "Debuggee must be paused to read registers");
        }
        return make_reply(true, nonce, op, read_registers_json());
    }

    if (op == "read_memory") {
        if (!DbgIsDebugging() || DbgIsRunning()) {
            return make_reply(false, nonce, op, "{}", "Debuggee must be paused to read memory");
        }
        uint64_t addr = 0, sz = 0;
        std::string err;
        if (!resolve_target_address(req, addr, err)) {
            return make_reply(false, nonce, op, "{}", err);
        }
        if (!json_get_u64(req, "size", sz) || sz < 1 || sz > 256) {
            return make_reply(false, nonce, op, "{}", "Memory read size must be 1..256 bytes");
        }
        std::vector<unsigned char> mem((size_t)sz, 0);
        if (!DbgMemRead((duint)addr, mem.data(), (duint)sz)) {
            return make_reply(false, nonce, op, "{}", "DbgMemRead failed");
        }
        std::string hex;
        hex.reserve((size_t)sz * 2);
        for (size_t i = 0; i < (size_t)sz; ++i) {
            char b[4];
            sprintf(b, "%02x", mem[i]);
            hex += b;
        }
        char buf[1024];
        snprintf(buf, sizeof(buf), "{\"address\":\"%s\",\"size\":%llu,\"bytes_hex\":\"%s\"}",
                 hex_u64(addr).c_str(), (unsigned long long)sz, hex.c_str());
        return make_reply(true, nonce, op, buf);
    }

    if (op == "read_disassembly") {
        if (!DbgIsDebugging() || DbgIsRunning()) {
            return make_reply(false, nonce, op, "{}", "Debuggee must be paused to read disassembly");
        }
        uint64_t addr = 0;
        std::string err;
        if (!resolve_target_address(req, addr, err)) {
            addr = (uint64_t)DbgValFromString("rip");
        }
        uint64_t count = 4;
        json_get_u64(req, "count", count);
        if (count < 1 || count > 16) {
            return make_reply(false, nonce, op, "{}", "Disassembly count must be 1..16");
        }
        std::string arr = "{\"start_address\":\"" + hex_u64(addr) + "\",\"instructions\":[";
        uint64_t cur = addr;
        for (uint64_t i = 0; i < count; ++i) {
            if (i) arr += ",";
            BASIC_INSTRUCTION_INFO bi;
            memset(&bi, 0, sizeof(bi));
            DbgDisasmFastAt((duint)cur, &bi);
            int isz = bi.size > 0 && bi.size <= 16 ? bi.size : 1;
            unsigned char raw[16] = {0};
            std::string bhex;
            if (DbgMemRead((duint)cur, raw, (duint)isz)) {
                for (int j = 0; j < isz; ++j) {
                    char hb[4];
                    sprintf(hb, "%02x", raw[j]);
                    bhex += hb;
                }
            }
            char item[512];
            snprintf(item, sizeof(item),
                "{\"address\":\"%s\",\"size\":%d,\"bytes_hex\":\"%s\",\"instruction\":\"%s\",\"branch\":%s,\"call\":%s}",
                hex_u64(cur).c_str(), isz, bhex.c_str(), json_escape(bi.instruction).c_str(),
                bi.branch ? "true" : "false", bi.call ? "true" : "false");
            arr += item;
            cur += (uint64_t)isz;
        }
        arr += "]}";
        return make_reply(true, nonce, op, arr);
    }

    if (op == "stop_and_exit") {
        if (DbgIsDebugging()) {
            DbgCmdExec("stop");
            DWORD start = GetTickCount();
            while (DbgIsDebugging() && (GetTickCount() - start) < 4000) {
                Sleep(50);
            }
        }
        should_exit_gui = true;
        return make_reply(true, nonce, op, "{\"closing\":true}");
    }

    return make_reply(false, nonce, op, "{}", "Operation not allowlisted");
}

DWORD WINAPI pipe_server_thread(LPVOID) {
    g_running_thread.store(true);
    std::string sddl = "D:P(A;;GA;;;" + g_cfg.allowed_sid + ")";
    PSECURITY_DESCRIPTOR pSD = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl.c_str(), SDDL_REVISION_1, &pSD, NULL)) {
        g_running_thread.store(false);
        return 1;
    }
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = pSD;
    sa.bInheritHandle = FALSE;

    while (!g_stop.load()) {
        HANDLE hPipe = CreateNamedPipeA(
            g_cfg.pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            5000,
            &sa
        );
        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(100);
            continue;
        }
        BOOL connected = ConnectNamedPipe(hPipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected && !g_stop.load()) {
            std::vector<char> rbuf(32768);
            DWORD rd = 0;
            if (ReadFile(hPipe, rbuf.data(), (DWORD)rbuf.size() - 1, &rd, NULL) && rd > 0) {
                std::string req(rbuf.data(), rd);
                bool exit_gui = false;
                std::string resp = handle_request(req, exit_gui);
                DWORD wr = 0;
                WriteFile(hPipe, resp.data(), (DWORD)resp.size(), &wr, NULL);
                FlushFileBuffers(hPipe);
                DisconnectNamedPipe(hPipe);
                CloseHandle(hPipe);
                if (exit_gui) {
                    g_stop.store(true);
                    Sleep(50);
                    GuiCloseApplication();
                    break;
                }
                continue;
            }
        }
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
    }

    LocalFree(pSD);
    g_running_thread.store(false);
    return 0;
}

void cb_init_debug(CBTYPE, void* info) {
    PLUG_CB_INITDEBUG* p = (PLUG_CB_INITDEBUG*)info;
    std::lock_guard<std::mutex> lk(g_state_mu);
    g_last_event = "init";
    if (p && p->szFileName) g_debuggee_path = p->szFileName;
}

void cb_create_process(CBTYPE, void* info) {
    PLUG_CB_CREATEPROCESS* p = (PLUG_CB_CREATEPROCESS*)info;
    std::lock_guard<std::mutex> lk(g_state_mu);
    if (p) {
        if (p->fdProcessInfo) {
            g_debuggee_pid = p->fdProcessInfo->dwProcessId;
            if (p->fdProcessInfo->hProcess) {
                g_debuggee_created_ft = get_process_created_ft(p->fdProcessInfo->hProcess);
                std::string img = get_process_image_path(p->fdProcessInfo->hProcess);
                if (!img.empty()) g_debuggee_path = img;
            }
        }
        if (p->CreateProcessInfo && p->CreateProcessInfo->lpBaseOfImage) {
            g_module_base = (uint64_t)(uintptr_t)p->CreateProcessInfo->lpBaseOfImage;
        } else if (p->modInfo && p->modInfo->BaseOfImage) {
            g_module_base = (uint64_t)p->modInfo->BaseOfImage;
        }
        if (g_debuggee_path.empty() && p->DebugFileName) {
            g_debuggee_path = p->DebugFileName;
        }
    }
}

void cb_system_bp(CBTYPE, void*) {
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_pause_seq++;
        g_last_event = "system_breakpoint";
    }
    if (g_pause_event) SetEvent(g_pause_event);
}

void cb_breakpoint(CBTYPE, void* info) {
    PLUG_CB_BREAKPOINT* p = (PLUG_CB_BREAKPOINT*)info;
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_pause_seq++;
        g_last_event = "breakpoint";
        if (p && p->breakpoint) g_last_bp_addr = (uint64_t)p->breakpoint->addr;
    }
    if (g_pause_event) SetEvent(g_pause_event);
}

void cb_pause(CBTYPE, void*) {
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_pause_seq++;
        g_last_event = "paused";
    }
    if (g_pause_event) SetEvent(g_pause_event);
}

void cb_stepped(CBTYPE, void*) {
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_pause_seq++;
        g_last_event = "stepped";
    }
    if (g_pause_event) SetEvent(g_pause_event);
}

void cb_resume(CBTYPE, void*) {
    std::lock_guard<std::mutex> lk(g_state_mu);
    g_last_event = "running";
}

void cb_exit_or_stop(CBTYPE, void*) {
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_pause_seq++;
        g_last_event = "stopped";
        g_debuggee_pid = 0;
        g_debuggee_created_ft = 0;
        g_module_base = 0;
    }
    if (g_pause_event) SetEvent(g_pause_event);
}

void cb_exception(CBTYPE, void* info) {
    PLUG_CB_EXCEPTION* p = (PLUG_CB_EXCEPTION*)info;
    std::lock_guard<std::mutex> lk(g_state_mu);
    if (p && p->Exception) {
        g_last_exception_code = (uint32_t)p->Exception->ExceptionRecord.ExceptionCode;
    }
}

}  // namespace

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct) {
    initStruct->pluginVersion = PLUGIN_VERSION;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    strncpy(initStruct->pluginName, PLUGIN_NAME, sizeof(initStruct->pluginName) - 1);
    initStruct->pluginName[sizeof(initStruct->pluginName) - 1] = '\0';
    g_plugin_handle = initStruct->pluginHandle;

    g_debugger_created_ft = get_process_created_ft(GetCurrentProcess());
    g_debugger_exe_path = get_process_image_path(GetCurrentProcess());
    g_debugger_sid = get_current_user_sid();
    ProcessIdToSessionId(GetCurrentProcessId(), &g_debugger_session_id);

    HMODULE hSelf = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)&pluginit, &hSelf) && hSelf) {
        char pbuf[1024];
        if (GetModuleFileNameA(hSelf, pbuf, sizeof(pbuf)) > 0) {
            g_plugin_path = pbuf;
            compute_file_sha256(g_plugin_path, g_plugin_sha256);
        }
    }

    if (!load_config_file()) {
        return true;  // Stay dormant when REA_X64DBG_GUI_CFG is not configured.
    }

    // Strict Session & User SID self-attestation gate: refuse Session 0 or foreign user.
    if (g_debugger_session_id == 0 || g_debugger_session_id != g_cfg.allowed_session_id
            || g_debugger_sid != g_cfg.allowed_sid) {
        g_cfg.valid = false;
        return true;
    }

    g_pause_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    _plugin_registercallback(g_plugin_handle, CB_INITDEBUG, cb_init_debug);
    _plugin_registercallback(g_plugin_handle, CB_CREATEPROCESS, cb_create_process);
    _plugin_registercallback(g_plugin_handle, CB_SYSTEMBREAKPOINT, cb_system_bp);
    _plugin_registercallback(g_plugin_handle, CB_BREAKPOINT, cb_breakpoint);
    _plugin_registercallback(g_plugin_handle, CB_PAUSEDEBUG, cb_pause);
    _plugin_registercallback(g_plugin_handle, CB_STEPPED, cb_stepped);
    _plugin_registercallback(g_plugin_handle, CB_RESUMEDEBUG, cb_resume);
    _plugin_registercallback(g_plugin_handle, CB_EXITPROCESS, cb_exit_or_stop);
    _plugin_registercallback(g_plugin_handle, CB_STOPDEBUG, cb_exit_or_stop);
    _plugin_registercallback(g_plugin_handle, CB_EXCEPTION, cb_exception);
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct) {
    if (setupStruct) {
        g_hwnd_dlg = setupStruct->hwndDlg;
    }
    if (g_cfg.valid && !g_pipe_thread) {
        g_pipe_thread = CreateThread(NULL, 0, pipe_server_thread, NULL, 0, NULL);
    }
}

extern "C" __declspec(dllexport) bool plugstop() {
    g_stop.store(true);
    if (g_pause_event) SetEvent(g_pause_event);
    if (g_cfg.valid) {
        // Wake ConnectNamedPipe if still waiting.
        HANDLE h = CreateFileA(g_cfg.pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    if (g_pipe_thread) {
        WaitForSingleObject(g_pipe_thread, 2000);
        CloseHandle(g_pipe_thread);
        g_pipe_thread = NULL;
    }
    if (g_pause_event) {
        CloseHandle(g_pause_event);
        g_pause_event = NULL;
    }
    return true;
}
