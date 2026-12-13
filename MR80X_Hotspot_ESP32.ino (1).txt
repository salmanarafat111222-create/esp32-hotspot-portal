#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <HTTPClient.h>
#include <LittleFS.h>
#include <time.h>
#include <esp_wifi.h>
#include <lwip/netif.h>
#include <lwip/etharp.h>
#include <mbedtls/version.h>
#include <mbedtls/rsa.h>
#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/base64.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

// ====== CONFIG ======
const char* STA_SSID = "Taskia";
const char* STA_PASS = "05582501s";
const char* AP_SSID  = "Hotspot_Login";
const char* ROUTER_IP = "192.168.1.1";
const char* ROUTER_USER = "admin";
const char* ROUTER_PASS = "admin123salman123";
const char* ADMIN_KEY = "admin123salman123"; // /admin?pass=admin123salman123

WebServer server(80);
DNSServer dnsServer;

struct ClientRec { String mac; String name; unsigned long exp; };
struct VoucherRec { String code; unsigned long sec; };
std::vector<ClientRec> clients;
std::vector<VoucherRec> vouchers;

// ====== CRYPTO HELPERS ======
String aesKey, aesIv, authHash;
String pwdNN, pwdEE, sigNN, sigEE, stok, sysauth;
long seqNum = 0;

String md5Hex(const String& in) {
  uint8_t out[16];
  mbedtls_md5_context ctx;
  mbedtls_md5_init(&ctx);
#if MBEDTLS_VERSION_MAJOR >= 3
  mbedtls_md5_starts(&ctx);
  mbedtls_md5_update(&ctx, (const uint8_t*)in.c_str(), in.length());
  mbedtls_md5_finish(&ctx, out);
#else
  mbedtls_md5_starts_ret(&ctx);
  mbedtls_md5_update_ret(&ctx, (const uint8_t*)in.c_str(), in.length());
  mbedtls_md5_finish_ret(&ctx, out);
#endif
  mbedtls_md5_free(&ctx);
  char buf[33];
  for (int i = 0; i < 16; i++) sprintf(buf + i * 2, "%02x", out[i]);
  buf[32] = 0;
  return String(buf);
}

String randHex16() {
  char buf[17];
  for (int i = 0; i < 8; i++) sprintf(buf + i * 2, "%02x", (uint8_t)(esp_random() & 0xFF));
  buf[16] = 0;
  return String(buf);
}

String urlEncode(const String& s) {
  String r = "";
  const char* hex = "0123456789ABCDEF";
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') r += c;
    else { r += '%'; r += hex[(c >> 4) & 0xF]; r += hex[c & 0xF]; }
  }
  return r;
}

String rsaEncryptHex(const String& data, const String& nnHex, const String& eeHex) {
  mbedtls_rsa_context rsa;
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr_drbg;
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr_drbg);
  mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, (const uint8_t*)"esp32", 5);
#if MBEDTLS_VERSION_MAJOR >= 3
  mbedtls_rsa_init(&rsa);
#else
  mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
#endif
  mbedtls_mpi N, E;
  mbedtls_mpi_init(&N); mbedtls_mpi_init(&E);
  mbedtls_mpi_read_string(&N, 16, nnHex.c_str());
  mbedtls_mpi_read_string(&E, 16, eeHex.c_str());
  mbedtls_rsa_import(&rsa, &N, NULL, NULL, NULL, &E);
  mbedtls_rsa_complete(&rsa);

  size_t klen = mbedtls_rsa_get_len(&rsa);
  uint8_t* out = (uint8_t*)malloc(klen);
  String res = "";
  for (size_t pos = 0; pos < data.length(); pos += 53) {
    String chunk = data.substring(pos, min(pos + 53, data.length()));
#if MBEDTLS_VERSION_MAJOR >= 3
    int rc = mbedtls_rsa_pkcs1_encrypt(&rsa, mbedtls_ctr_drbg_random, &ctr_drbg, chunk.length(), (const uint8_t*)chunk.c_str(), out);
#else
    int rc = mbedtls_rsa_pkcs1_encrypt(&rsa, mbedtls_ctr_drbg_random, &ctr_drbg, MBEDTLS_RSA_PUBLIC, chunk.length(), (const uint8_t*)chunk.c_str(), out);
#endif
    if (rc == 0) {
      for (size_t i = 0; i < klen; i++) {
        char hx[3]; sprintf(hx, "%02x", out[i]); res += hx;
      }
    }
  }
  free(out);
  mbedtls_mpi_free(&N); mbedtls_mpi_free(&E);
  mbedtls_rsa_free(&rsa); mbedtls_ctr_drbg_free(&ctr_drbg); mbedtls_entropy_free(&entropy);
  return res;
}

String aesEncryptB64(const String& plain) {
  size_t len = plain.length();
  size_t pad = 16 - (len % 16);
  size_t tot = len + pad;
  uint8_t* buf = (uint8_t*)malloc(tot);
  memcpy(buf, plain.c_str(), len);
  memset(buf + len, pad, pad);

  uint8_t iv[16];
  memcpy(iv, aesIv.c_str(), 16);
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, (const uint8_t*)aesKey.c_str(), 128);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, tot, iv, buf, buf);
  mbedtls_aes_free(&aes);

  size_t b64len = 0;
  mbedtls_base64_encode(NULL, 0, &b64len, buf, tot);
  uint8_t* b64 = (uint8_t*)malloc(b64len + 1);
  mbedtls_base64_encode(b64, b64len + 1, &b64len, buf, tot);
  b64[b64len] = 0;
  String out = String((char*)b64);
  free(buf); free(b64);
  return out;
}

String aesDecryptB64(const String& b64Str) {
  size_t dlen = 0;
  mbedtls_base64_decode(NULL, 0, &dlen, (const uint8_t*)b64Str.c_str(), b64Str.length());
  if (dlen == 0) return "";
  uint8_t* buf = (uint8_t*)malloc(dlen + 1);
  mbedtls_base64_decode(buf, dlen, &dlen, (const uint8_t*)b64Str.c_str(), b64Str.length());

  uint8_t iv[16];
  memcpy(iv, aesIv.c_str(), 16);
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, (const uint8_t*)aesKey.c_str(), 128);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, dlen, iv, buf, buf);
  mbedtls_aes_free(&aes);

  uint8_t pad = buf[dlen - 1];
  if (pad > 0 && pad <= 16 && pad <= dlen) dlen -= pad;
  buf[dlen] = 0;
  String out = String((char*)buf);
  free(buf);
  return out;
}

String jsonVal(const String& j, const String& key) {
  String k = "\"" + key + "\"";
  int p = j.indexOf(k);
  if (p < 0) return "";
  p = j.indexOf(':', p + k.length());
  if (p < 0) return "";
  while (p + 1 < (int)j.length() && (j[p + 1] == ' ' || j[p + 1] == '\"')) p++;
  if (j[p] == '\"') {
    int e = j.indexOf('\"', p + 1);
    return e > p ? j.substring(p + 1, e) : "";
  }
  int e = p + 1;
  while (e < (int)j.length() && j[e] != ',' && j[e] != '}' && j[e] != ']') e++;
  String v = j.substring(p + 1, e); v.trim();
  return v;
}

void jsonArr2(const String& j, const String& key, String& a, String& b) {
  int p = j.indexOf("\"" + key + "\"");
  if (p < 0) return;
  p = j.indexOf('[', p);
  int q1 = j.indexOf('\"', p), q2 = j.indexOf('\"', q1 + 1);
  int q3 = j.indexOf('\"', q2 + 1), q4 = j.indexOf('\"', q3 + 1);
  if (q1 > 0 && q2 > q1 && q3 > q2 && q4 > q3) {
    a = j.substring(q1 + 1, q2);
    b = j.substring(q3 + 1, q4);
  }
}

// ====== ROUTER API (TplinkRouter C6U) ======
String httpPostRaw(const String& url, const String& body, String* cookieOut = nullptr) {
  HTTPClient http;
  http.begin(url);
  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  if (sysauth.length()) http.addHeader("Cookie", "sysauth=" + sysauth);
  const char* hdrs[] = {"Set-Cookie"};
  http.collectHeaders(hdrs, 1);
  int code = http.POST(body);
  if (cookieOut && http.hasHeader("Set-Cookie")) {
    String sc = http.header("Set-Cookie");
    int p = sc.indexOf("sysauth=");
    if (p >= 0) {
      int e = sc.indexOf(';', p);
      *cookieOut = e > p ? sc.substring(p + 8, e) : sc.substring(p + 8);
    }
  }
  String resp = (code > 0) ? http.getString() : "";
  http.end();
  return resp;
}

bool routerLogin() {
  aesKey = randHex16(); aesIv = randHex16();
  authHash = md5Hex(String(ROUTER_USER) + String(ROUTER_PASS));
  sysauth = ""; stok = "";
  String base = "http://" + String(ROUTER_IP) + "/cgi-bin/luci/;stok=/login";
  String r1 = httpPostRaw(base + "?form=keys", "operation=read");
  jsonArr2(r1, "password", pwdNN, pwdEE);
  String r2 = httpPostRaw(base + "?form=auth", "operation=read");
  jsonArr2(r2, "key", sigNN, sigEE);
  seqNum = jsonVal(r2, "seq").toInt();
  if (!pwdNN.length() || !sigNN.length()) return false;

  String encPwd = rsaEncryptHex(ROUTER_PASS, pwdNN, pwdEE);
  String encData = aesEncryptB64("operation=login&password=" + encPwd);
  String sigStr = "k=" + aesKey + "&i=" + aesIv + "&h=" + authHash + "&s=" + String(seqNum + encData.length());
  String sign = rsaEncryptHex(sigStr, sigNN, sigEE);
  String r3 = httpPostRaw(base + "?form=login", "sign=" + sign + "&data=" + urlEncode(encData), &sysauth);
  String dec = aesDecryptB64(jsonVal(r3, "data"));
  stok = jsonVal(dec, "stok");
  return stok.length() > 0 && sysauth.length() > 0;
}

String routerReq(const String& path, const String& rawBody) {
  String encData = aesEncryptB64(rawBody);
  String sigStr = "h=" + authHash + "&s=" + String(seqNum + encData.length());
  String sign = rsaEncryptHex(sigStr, sigNN, sigEE);
  String url = "http://" + String(ROUTER_IP) + "/cgi-bin/luci/;stok=" + stok + "/" + path;
  String r = httpPostRaw(url, "sign=" + sign + "&data=" + urlEncode(encData));
  return aesDecryptB64(jsonVal(r, "data"));
}

void routerLogout() {
  if (stok.length()) routerReq("admin/system?form=logout", "operation=write");
  stok = ""; sysauth = "";
}

bool wlAdd(const String& macDash, const String& name) {
  if (!routerLogin()) return false;
  String nw = "{\"name\":\"" + name + "\",\"mac\":\"" + macDash + "\"}";
  String body = "operation=insert&new=" + urlEncode(nw) + "&index=0";
  String res = routerReq("admin/access_control?form=white_list", body);
  routerLogout();
  return res.indexOf("\"success\":true") >= 0;
}

bool wlRemove(const String& macDash) {
  if (!routerLogin()) return false;
  String res = routerReq("admin/access_control?form=white_list", "operation=load");
  int idx = 0, p = 0;
  bool ok = false;
  while ((p = res.indexOf("\"mac\"", p)) >= 0) {
    String m = jsonVal(res.substring(p - 1, p + 40), "mac");
    m.toUpperCase();
    if (m == macDash) {
      String body = "operation=remove&key=" + urlEncode(m) + "&index=" + String(idx);
      String r2 = routerReq("admin/access_control?form=white_list", body);
      ok = r2.indexOf("\"success\":true") >= 0;
      break;
    }
    idx++; p += 5;
  }
  routerLogout();
  return ok;
}

// ====== STORAGE (LittleFS) ======
void saveDB() {
  File f = LittleFS.open("/clients.txt", "w");
  for (auto& c : clients) f.printf("%s|%s|%lu\n", c.mac.c_str(), c.name.c_str(), c.exp);
  f.close();
  File v = LittleFS.open("/vouchers.txt", "w");
  for (auto& x : vouchers) v.printf("%s|%lu\n", x.code.c_str(), x.sec);
  v.close();
}

void loadDB() {
  clients.clear(); vouchers.clear();
  if (LittleFS.exists("/clients.txt")) {
    File f = LittleFS.open("/clients.txt", "r");
    while (f.available()) {
      String l = f.readStringUntil('\n'); l.trim();
      int a = l.indexOf('|'), b = l.indexOf('|', a + 1);
      if (a > 0 && b > a) clients.push_back({l.substring(0, a), l.substring(a + 1, b), (unsigned long)l.substring(b + 1).toInt()});
    }
    f.close();
  }
  if (LittleFS.exists("/vouchers.txt")) {
    File f = LittleFS.open("/vouchers.txt", "r");
    while (f.available()) {
      String l = f.readStringUntil('\n'); l.trim();
      int a = l.indexOf('|');
      if (a > 0) vouchers.push_back({l.substring(0, a), (unsigned long)l.substring(a + 1).toInt()});
    }
    f.close();
  }
}

bool isHotspotClient(const String& mac) {
  for (auto& c : clients) if (c.mac == mac) return true;
  return false;
}

String getClientMacDash() {
  IPAddress ip = server.client().remoteIP();
  ip4_addr_t ip4; IP4_ADDR(&ip4, ip[0], ip[1], ip[2], ip[3]);
  for (struct netif* n = netif_list; n != NULL; n = n->next) {
    struct eth_addr* eth = nullptr;
    const ip4_addr_t* ret_ip = nullptr;
    if (etharp_find_addr(n, &ip4, &eth, &ret_ip) >= 0 && eth != nullptr) {
      char buf[18];
      sprintf(buf, "%02X-%02X-%02X-%02X-%02X-%02X", eth->addr[0], eth->addr[1], eth->addr[2], eth->addr[3], eth->addr[4], eth->addr[5]);
      return String(buf);
    }
  }
  return "";
}

// ====== WEB PAGES ======
void handlePortal() {
  String mac = getClientMacDash();
  String html = R"raw(<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:sans-serif;background:#0b1120;color:#fff;padding:18px;max-width:420px;margin:auto}
.c{background:#131c31;padding:16px;border-radius:12px;border:1px solid #1e293b}
input,button{width:100%;padding:11px;margin:6px 0;border-radius:8px;border:1px solid #334155;box-sizing:border-box}
input{background:#0f172a;color:#fff}button{background:#2563eb;color:#fff;font-weight:700;border:none}
.ok{background:#10b981}.warn{background:#1e293b;padding:10px;border-radius:8px;font-size:12px;color:#fbbf24;margin-top:8px}</style></head><body>
<div class="c"><h2>Hotspot Zone</h2><p style="font-size:12px;color:#94a3b8">Your Device MAC: <b>)raw" + (mac.length() ? mac : "Unknown") + R"raw(</b></p>
<div id="f"><input id="nm" placeholder="Your Name"><input id="cd" placeholder="Voucher Code (e.g. 7D-1234)">
<button onclick="go()">Activate & Connect</button>
<div class="warn">Tip: Set Wi-Fi Privacy to <b>Use Device MAC</b> so your MAC stays the same on <b>Taskia</b>.</div></div>
<div id="ok" style="display:none"><h3 style="color:#10b981">Approved!</h3>
<p>Connect to Wi-Fi: <b>Taskia</b><br>Password: <b>05582501s</b></p>
<button class="ok" onclick="navigator.clipboard.writeText('05582501s');alert('Password Copied!')">Copy Password</button></div>
<p id="err" style="color:#ef4444;font-size:13px"></p></div>
<script>async function go(){let r=await fetch('/redeem',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
body:'name='+encodeURIComponent(nm.value)+'&code='+encodeURIComponent(cd.value)});let j=await r.text();
if(j=='OK'){f.style.display='none';ok.style.display='block'}else err.textContent=j}</script></body></html>)raw";
  server.send(200, "text/html", html);
}

void handleRedeem() {
  String mac = getClientMacDash();
  String name = server.arg("name"); if (!name.length()) name = "Guest";
  String code = server.arg("code"); code.trim(); code.toUpperCase();
  if (!mac.length()) { server.send(400, "text/plain", "MAC not detected"); return; }
  int vi = -1;
  for (int i = 0; i < (int)vouchers.size(); i++) if (vouchers[i].code == code) { vi = i; break; }
  if (vi < 0) { server.send(400, "text/plain", "Invalid Voucher Code"); return; }
  if (!wlAdd(mac, name)) { server.send(500, "text/plain", "Router busy, try again"); return; }

  unsigned long now = time(nullptr);
  clients.push_back({mac, name, now + vouchers[vi].sec});
  vouchers.erase(vouchers.begin() + vi);
  saveDB();
  server.send(200, "text/plain", "OK");
}

void handleAdmin() {
  if (server.arg("pass") != ADMIN_KEY) { server.send(403, "text/plain", "Forbidden"); return; }
  unsigned long now = time(nullptr);
  String h = "<html><head><meta name='viewport' content='width=device-width,initial-scale=1'><style>body{font-family:sans-serif;background:#0b1120;color:#fff;padding:12px} .c{background:#131c31;padding:12px;border-radius:10px;margin-bottom:10px} a,button{background:#2563eb;color:#fff;padding:6px 10px;border-radius:6px;text-decoration:none;border:none;font-size:12px} .r{background:#ef4444}</style></head><body>";
  h += "<div class='c'><h3>Generate Voucher</h3><a href='/gen?pass=" + String(ADMIN_KEY) + "&d=1'>+1 Day</a> <a href='/gen?pass=" + String(ADMIN_KEY) + "&d=7'>+7 Days</a> <a href='/gen?pass=" + String(ADMIN_KEY) + "&d=30'>+30 Days</a> <a href='/gen?pass=" + String(ADMIN_KEY) + "&m=5'>+5 Min (Test)</a><br><br><b>Unused Vouchers:</b><br>";
  for (auto& v : vouchers) h += v.code + " (" + String(v.sec / 60) + "m)<br>";
  h += "</div><div class='c'><h3>Hotspot Clients (App Managed)</h3>";
  for (auto& c : clients) {
    long rem = (long)c.exp - (long)now;
    h += c.name + " [" + c.mac + "] • " + String(rem > 0 ? rem / 60 : 0) + "m left <a class='r' href='/del?pass=" + String(ADMIN_KEY) + "&mac=" + c.mac + "'>Remove</a><br><br>";
  }
  h += "</div><div class='c'><h3>Protected Home Devices (Router Admin)</h3><p style='font-size:12px;color:#94a3b8'>Home devices added on 192.168.1.1 are locked and cannot be removed from here.</p></div></body></html>";
  server.send(200, "text/html", h);
}

void handleGen() {
  if (server.arg("pass") != ADMIN_KEY) return;
  unsigned long sec = server.hasArg("m") ? server.arg("m").toInt() * 60UL : server.arg("d").toInt() * 86400UL;
  String prefix = server.hasArg("m") ? server.arg("m") + "M-" : server.arg("d") + "D-";
  String code = prefix + String(1000 + (esp_random() % 9000));
  vouchers.push_back({code, sec}); saveDB();
  server.sendHeader("Location", "/admin?pass=" + String(ADMIN_KEY));
  server.send(302, "text/plain", "");
}

void handleDel() {
  if (server.arg("pass") != ADMIN_KEY) return;
  String mac = server.arg("mac"); mac.toUpperCase();
  if (!isHotspotClient(mac)) { server.send(403, "text/plain", "Protected Home Device!"); return; }
  if (wlRemove(mac)) {
    for (int i = 0; i < (int)clients.size(); i++) if (clients[i].mac == mac) { clients.erase(clients.begin() + i); break; }
    saveDB();
  }
  server.sendHeader("Location", "/admin?pass=" + String(ADMIN_KEY));
  server.send(302, "text/plain", "");
}

// ====== SETUP & LOOP ======
unsigned long lastCheck = 0;
void setup() {
  Serial.begin(115200);
  LittleFS.begin(true);
  loadDB();

  WiFi.mode(WIFI_AP_STA);
  WiFi.begin(STA_SSID, STA_PASS);
  while (WiFi.status() != WL_CONNECTED) delay(500);
  configTime(6 * 3600, 0, "pool.ntp.org", "time.google.com");

  WiFi.softAP(AP_SSID);
  dnsServer.start(53, "*", WiFi.softAPIP());

  server.on("/", handlePortal);
  server.on("/redeem", HTTP_POST, handleRedeem);
  server.on("/admin", handleAdmin);
  server.on("/gen", handleGen);
  server.on("/del", handleDel);
  server.onNotFound(handlePortal);
  server.begin();
}

void loop() {
  dnsServer.processNextRequest();
  server.handleClient();
  if (millis() - lastCheck > 60000) {
    lastCheck = millis();
    unsigned long now = time(nullptr);
    if (now > 1700000000) {
      for (int i = (int)clients.size() - 1; i >= 0; i--) {
        if (now >= clients[i].exp && wlRemove(clients[i].mac)) {
          clients.erase(clients.begin() + i);
          saveDB();
        }
      }
    }
  }
}
