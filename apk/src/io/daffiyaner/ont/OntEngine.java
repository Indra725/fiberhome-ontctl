package io.daffiyaner.ont;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Mesin ONT FiberHome murni Java (tanpa Termux / tanpa server HTTP lokal).
 * Fitur: deteksi ONT, generate password dari MAC, probe telnet pabrik,
 * decode config backup (XOR 9527 + AES-128), dan uplink PON -> LAN via TCP telnet.
 */
public final class OntEngine {
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final Charset ISO8859 = Charset.forName("ISO-8859-1");

    private static final String UPPER = "ACDFGHJMNPRSTUWXY";
    private static final String LOWER = "abcdfghjkmpstuwxy";
    private static final String DIGIT = "2345679";
    private static final String SYMBOL = "!@$&%";

    private static final byte[] AES_KEY_ECB = "ABCDEFGHIJKLMNOP".getBytes(UTF8);
    private static final byte[] AES_KEY_CBC = "opqrstuvwxyz{|}~".getBytes(UTF8);
    private static final int XOR_CONST = 9527;

    private static final Pattern MAC_RE = Pattern.compile("^([0-9A-F]{2}:){5}[0-9A-F]{2}$");
    private static final Pattern TITLE_RE = Pattern.compile("(?is)<title>(.*?)</title>");
    private static final Pattern ARP_MAC_RE = Pattern.compile("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}");
    private static final Pattern HEX_RE = Pattern.compile("^[A-Fa-f0-9]+$");
    private static final Pattern HEX16_RE = Pattern.compile("^[A-Fa-f0-9]{16,}$");
    private static final Pattern PRINTABLE_PW_RE = Pattern.compile("^[ -~]{4,64}$");
    private static final Pattern PW_RE = Pattern.compile(
            "(?i)((?:Web|SUser|Super|Config|VoIP|PP[Pp][Oo][Ee]|TR0?69|Cwmp|"
                    + "WAN|SSID|WLAN|LAN)?(?:SuperAdmin|SuperUser|Admin|User)?"
                    + "(?:Password|PassPhrase|KeyPassPhrase|TempPassphrase|Secret|"
                    + "AuthPassword|PWD|Passwd))(?:[\\s:=]+[\"']?([^\"'\\s,;<>)]+|"
                    + "[A-Fa-f0-9]{16,}))");

    private static final Pattern LOGIN_PROMPT = Pattern.compile("(?i)(login|username|user name)\\s*[:>]");
    private static final Pattern PASS_PROMPT = Pattern.compile("(?i)password\\s*[:>]");
    private static final Pattern SHELL_PROMPT = Pattern.compile("(?i)(Config\\s*#|WAP[>-]|User[>-]|[#>]\\s*$|busybox|welcome)");
    private static final Pattern BAD_LOGIN = Pattern.compile("(?i)(incorrect|invalid|failed|denied|wrong|password error|access denied|try again|login error)");
    private static final Pattern CLI_PROMPT = Pattern.compile("[#>] ?$");

    public interface LogSink {
        void write(String line);
    }

    private OntEngine() {
    }

    // ---- Utility -------------------------------------------------------------
    public static String portState(String ip, int port, int timeoutMs) {
        Socket s = null;
        try {
            s = new Socket();
            s.connect(new InetSocketAddress(ip, port), timeoutMs);
            return "open";
        } catch (IOException e) {
            return "closed";
        } finally {
            closeQuietly(s);
        }
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static String toHexUpper(byte[] data) {
        char[] hex = "0123456789ABCDEF".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    private static byte[] fromHex(String s) {
        int len = s.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                    + Character.digit(s.charAt(i + 1), 16));
        }
        return out;
    }

    private static double printableRatio(byte[] b) {
        if (b == null || b.length == 0) {
            return 0.0;
        }
        int n = 0;
        for (byte value : b) {
            int x = value & 0xFF;
            if ((x >= 32 && x < 127) || x == 9 || x == 10 || x == 13) {
                n++;
            }
        }
        return (double) n / b.length;
    }

    // ---- Detect ONT ----------------------------------------------------------
    public static JSONObject httpTitle(String ip, int port) {
        JSONObject res = new JSONObject();
        String[] schemes = {"http", "https"};
        for (String scheme : schemes) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(scheme + "://" + ip + ":" + port + "/");
                conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(3000);
                conn.setReadTimeout(3500);
                conn.setInstanceFollowRedirects(true);
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android) Mobile");
                String server = conn.getHeaderField("Server");
                InputStream is = conn.getResponseCode() >= 400 ? conn.getErrorStream() : conn.getInputStream();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                if (is != null) {
                    byte[] buf = new byte[4096];
                    int r;
                    while ((r = is.read(buf)) != -1 && baos.size() < 200000) {
                        baos.write(buf, 0, r);
                    }
                    is.close();
                }
                String body = new String(baos.toByteArray(), UTF8);
                Matcher m = TITLE_RE.matcher(body);
                String title = m.find() ? m.group(1).replaceAll("<[^>]+>", "").trim() : "";
                if (title.length() > 120) {
                    title = title.substring(0, 120);
                }
                res.put("ok", true);
                res.put("scheme", scheme);
                res.put("server", server != null ? server : "");
                res.put("title", title);
                return res;
            } catch (Exception ignored) {
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        try {
            res.put("ok", false);
            res.put("scheme", "http");
            res.put("server", "");
            res.put("title", "");
        } catch (JSONException ignored) {
        }
        return res;
    }

    public static String arpMac(String ip) {
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/net/arp"));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith(ip + " ") || line.startsWith(ip + "\t")) {
                    Matcher m = ARP_MAC_RE.matcher(line);
                    if (m.find()) {
                        String mac = m.group(0).toUpperCase(Locale.US);
                        if (!"00:00:00:00:00:00".equals(mac)) {
                            return mac;
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (br != null) {
                try {
                    br.close();
                } catch (IOException ignored) {
                }
            }
        }
        return "";
    }

    public static JSONObject detectOnt(String ip) {
        JSONObject out = new JSONObject();
        try {
            JSONObject web = httpTitle(ip, 80);
            JSONObject ports = new JSONObject();
            ports.put("23", portState(ip, 23, 2000));
            ports.put("22", portState(ip, 22, 2000));
            ports.put("80", portState(ip, 80, 2000));
            out.put("ip", ip);
            out.put("web", web);
            out.put("ports", ports);
            out.put("mac", arpMac(ip));
        } catch (JSONException ignored) {
        }
        return out;
    }

    // ---- Password Generator --------------------------------------------------
    public static String genSuperadmin(String mac) {
        if (mac == null) {
            throw new IllegalArgumentException("format MAC salah, contoh AA:BB:CC:DD:EE:FF");
        }
        String m = mac.trim().toUpperCase(Locale.US);
        if (!MAC_RE.matcher(m).matches()) {
            throw new IllegalArgumentException("format MAC salah, contoh AA:BB:CC:DD:EE:FF");
        }
        String digest;
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            digest = toHexUpper(md.digest((m + "AEJLY").getBytes(UTF8))).toLowerCase(Locale.US);
        } catch (Exception e) {
            throw new IllegalStateException("MD5 gagal: " + e.getMessage());
        }
        int[] vals = new int[20];
        for (int i = 0; i < 20; i++) {
            vals[i] = Integer.parseInt(digest.substring(i, i + 1), 16);
        }
        char[] pw = new char[16];
        for (int i = 0; i < 16; i++) {
            int v = vals[i];
            int sel = v % 4;
            if (sel == 0) {
                pw[i] = UPPER.charAt((v * 2) % 17);
            } else if (sel == 1) {
                pw[i] = LOWER.charAt((v * 2 + 1) % 17);
            } else if (sel == 2) {
                pw[i] = DIGIT.charAt(6 - (v % 7));
            } else {
                pw[i] = SYMBOL.charAt(4 - (v % 5));
            }
        }
        Set<Integer> used = new HashSet<Integer>();
        int[] uniq = new int[4];
        for (int i = 0; i < 4; i++) {
            int p = (vals[16 + i] + 1) % 16;
            while (used.contains(p)) {
                p = (p + 1) % 16;
            }
            used.add(p);
            uniq[i] = p;
        }
        pw[uniq[0]] = UPPER.charAt((vals[16] * 2) % 17);
        pw[uniq[1]] = LOWER.charAt((vals[17] * 2 + 1) % 17);
        pw[uniq[2]] = DIGIT.charAt(6 - (vals[18] % 7));
        pw[uniq[3]] = SYMBOL.charAt(4 - (vals[19] % 5));
        return new String(pw);
    }

    public static String genTelnet(String mac) {
        if (mac == null) {
            throw new IllegalArgumentException("format MAC salah, contoh AA:BB:CC:DD:EE:FF");
        }
        String m = mac.trim().toUpperCase(Locale.US);
        if (!MAC_RE.matcher(m).matches()) {
            throw new IllegalArgumentException("format MAC salah, contoh AA:BB:CC:DD:EE:FF");
        }
        String clean = m.replace(":", "");
        return "Fh@" + clean.substring(clean.length() - 6);
    }

    public static JSONObject actionPass(String mac) {
        JSONObject out = new JSONObject();
        try {
            String m = mac == null ? "" : mac.trim().toUpperCase(Locale.US);
            if (!MAC_RE.matcher(m).matches()) {
                out.put("ok", false);
                out.put("error", "format MAC salah, contoh AA:BB:CC:DD:EE:FF");
                return out;
            }
            out.put("ok", true);
            out.put("mac", m);
            out.put("superadmin", genSuperadmin(m));
            out.put("telnet", genTelnet(m));
        } catch (JSONException ignored) {
        }
        return out;
    }

    // ---- Config Decoder (XOR 9527 + AES-128 ECB/CBC) -------------------------
    public static byte[] xorDecrypt(byte[] data) {
        int size = data.length;
        int start = size + XOR_CONST - (size / XOR_CONST);
        byte[] out = new byte[size];
        for (int j = 0; j < size; j++) {
            out[j] = (byte) ((data[j] & 0xFF) ^ ((start + j) & 0xFF));
        }
        return out;
    }

    private static byte[] pkcs7Unpad(byte[] data) {
        if (data == null || data.length == 0 || data.length % 16 != 0) {
            return data;
        }
        int pad = data[data.length - 1] & 0xFF;
        if (pad < 1 || pad > 16 || pad > data.length) {
            return data;
        }
        for (int i = data.length - pad; i < data.length; i++) {
            if ((data[i] & 0xFF) != pad) {
                return data;
            }
        }
        byte[] out = new byte[data.length - pad];
        System.arraycopy(data, 0, out, 0, out.length);
        return out;
    }

    private static byte[] aesDecrypt(byte[] data, byte[] key, byte[] iv) {
        if (data == null || data.length == 0 || data.length % 16 != 0) {
            return new byte[0];
        }
        try {
            String transform = iv != null ? "AES/CBC/NoPadding" : "AES/ECB/NoPadding";
            Cipher cipher = Cipher.getInstance(transform);
            SecretKeySpec ks = new SecretKeySpec(key, "AES");
            if (iv != null) {
                cipher.init(Cipher.DECRYPT_MODE, ks, new IvParameterSpec(iv));
            } else {
                cipher.init(Cipher.DECRYPT_MODE, ks);
            }
            return pkcs7Unpad(cipher.doFinal(data));
        } catch (Exception e) {
            return new byte[0];
        }
    }

    public static String tryPasswordDecode(String value) {
        if (value == null) {
            return "";
        }
        String v = value.trim();
        if (v.startsWith("\"") && v.endsWith("\"") && v.length() >= 2) {
            v = v.substring(1, v.length() - 1);
        }
        if (v.startsWith("'") && v.endsWith("'") && v.length() >= 2) {
            v = v.substring(1, v.length() - 1);
        }
        String lower = v.toLowerCase(Locale.US);
        if (v.isEmpty() || "n/a".equals(lower) || "null".equals(lower)
                || "none".equals(lower) || "-".equals(lower) || "0".equals(lower)) {
            return "";
        }
        if (PRINTABLE_PW_RE.matcher(v).matches() && !HEX16_RE.matcher(v).matches()) {
            return v;
        }
        if (HEX_RE.matcher(v).matches() && v.length() >= 32 && v.length() % 32 == 0) {
            byte[] data = fromHex(v);
            byte[][] ecbKeys = {AES_KEY_ECB, AES_KEY_CBC};
            for (byte[] key : ecbKeys) {
                byte[] out = aesDecrypt(data, key, null);
                if (out.length > 0 && printableRatio(out) > 0.9) {
                    return new String(out, UTF8).trim();
                }
            }
            byte[] cbc = aesDecrypt(data, AES_KEY_CBC, AES_KEY_CBC);
            if (cbc.length > 0 && printableRatio(cbc) > 0.9) {
                return new String(cbc, UTF8).trim();
            }
        }
        return "";
    }

    public static JSONObject decodeConfig(byte[] raw, String filename) {
        JSONObject res = new JSONObject();
        try {
            byte[] xored = xorDecrypt(raw);
            double rRaw = printableRatio(raw);
            double rXor = printableRatio(xored);
            boolean layered = rXor > rRaw;
            byte[] text = layered ? xored : raw;
            String s = new String(text, UTF8);

            JSONArray passwords = new JSONArray();
            Set<String> seen = new HashSet<String>();
            Matcher m = PW_RE.matcher(s);
            while (m.find()) {
                String name = m.group(1);
                String val = m.group(2);
                if (val == null || val.isEmpty() || val.length() > 256) {
                    continue;
                }
                String plain = tryPasswordDecode(val);
                if (!plain.isEmpty()) {
                    String key = name.toLowerCase(Locale.US) + "\0" + plain;
                    if (seen.add(key)) {
                        JSONObject item = new JSONObject();
                        item.put("name", name);
                        item.put("raw", val);
                        item.put("plain", plain);
                        passwords.put(item);
                    }
                }
            }

            res.put("file", filename != null && !filename.isEmpty() ? filename : "config.bin");
            res.put("size", raw.length);
            res.put("layered", layered);
            res.put("printable_ratio", Math.round(printableRatio(text) * 1000.0) / 1000.0);
            res.put("passwords", passwords);
        } catch (JSONException ignored) {
        }
        return res;
    }

    // ---- Telnet helpers (raw TCP + filter IAC bytes) -------------------------
    private static String readFiltered(InputStream in, ByteArrayOutputStream rawBuf, int maxRead) throws IOException {
        byte[] tmp = new byte[Math.min(1024, maxRead)];
        int n = in.read(tmp);
        if (n <= 0) {
            return null;
        }
        for (int i = 0; i < n; i++) {
            int b = tmp[i] & 0xFF;
            if (b == 0xFF && i + 2 < n) {
                // lewati negosiasi telnet IAC (WILL/WONT/DO/DONT)
                i += 2;
                continue;
            }
            if (b == 0xFF && i + 1 < n && (tmp[i + 1] & 0xFF) == 0xFF) {
                rawBuf.write(0xFF);
                i++;
                continue;
            }
            rawBuf.write(b);
        }
        return new String(rawBuf.toByteArray(), ISO8859);
    }

    private static String[] recvUntil(Socket sock, String[] keys, Pattern[] pats, long timeoutMs) {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        long end = System.currentTimeMillis() + timeoutMs;
        try {
            sock.setSoTimeout(300);
            InputStream in = sock.getInputStream();
            while (System.currentTimeMillis() < end && buf.size() < 16384) {
                try {
                    String txt = readFiltered(in, buf, 1024);
                    if (txt == null) {
                        break;
                    }
                    for (int i = 0; i < pats.length; i++) {
                        if (pats[i].matcher(txt).find()) {
                            return new String[]{keys[i], txt};
                        }
                    }
                } catch (java.net.SocketTimeoutException ignored) {
                } catch (IOException e) {
                    break;
                }
            }
        } catch (IOException ignored) {
        }
        String txt = new String(buf.toByteArray(), ISO8859);
        for (int i = 0; i < pats.length; i++) {
            if (pats[i].matcher(txt).find()) {
                return new String[]{keys[i], txt};
            }
        }
        return new String[]{"", txt};
    }

    private static void sendLine(Socket sock, String line) throws IOException {
        OutputStream out = sock.getOutputStream();
        out.write((line + "\r\n").getBytes(UTF8));
        out.flush();
    }

    private static List<String[]> buildCandidates(String mac6, String superadmin) {
        List<String> pws = new ArrayList<String>();
        if (superadmin != null && !superadmin.isEmpty()) {
            pws.add(superadmin);
        }
        if (mac6 != null && !mac6.isEmpty()) {
            pws.add("Fh@" + mac6);
        }
        pws.add("gpon");
        pws.add("root");
        pws.add("1234");
        pws.add("admin");

        List<String[]> pairs = new ArrayList<String[]>();
        String[] users = {"gpon", "root", "admin", "gepon", "user"};
        for (String user : users) {
            for (String pw : pws) {
                pairs.add(new String[]{user, pw});
            }
        }
        List<String[]> ordered = new ArrayList<String[]>();
        Set<String> seen = new LinkedHashSet<String>();
        if (mac6 != null && !mac6.isEmpty()) {
            addUnique(ordered, seen, "gpon", "Fh@" + mac6);
        }
        if (superadmin != null && !superadmin.isEmpty()) {
            addUnique(ordered, seen, "gpon", superadmin);
        }
        addUnique(ordered, seen, "gpon", "gpon");
        for (String[] pair : pairs) {
            addUnique(ordered, seen, pair[0], pair[1]);
        }
        return ordered;
    }

    private static void addUnique(List<String[]> list, Set<String> seen, String u, String p) {
        String key = u + "\0" + p;
        if (seen.add(key)) {
            list.add(new String[]{u, p});
        }
    }

    private static String lastLine(String s) {
        if (s == null) {
            return "";
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        String[] lines = trimmed.split("\\r?\\n");
        String last = lines[lines.length - 1];
        return last.length() > 80 ? last.substring(0, 80) : last;
    }

    // ---- Probe Telnet --------------------------------------------------------
    public static JSONObject probeTelnet(String ip, int port, String mac) {
        JSONObject res = new JSONObject();
        String macClean = mac == null ? "" : mac.trim().toUpperCase(Locale.US).replace(":", "");
        String mac6 = macClean.length() >= 6 ? macClean.substring(macClean.length() - 6) : "";
        String superadmin = "";
        if (mac != null && MAC_RE.matcher(mac.trim().toUpperCase(Locale.US)).matches()) {
            superadmin = genSuperadmin(mac);
        }
        List<String[]> cands = buildCandidates(mac6, superadmin);
        boolean ok = false;
        String hitUser = "";
        String hitPass = "";
        String hitPrompt = "";
        String note = "";
        int tried = 0;

        for (String[] pair : cands) {
            String user = pair[0];
            String pw = pair[1];
            Socket sock = null;
            try {
                sock = new Socket();
                sock.connect(new InetSocketAddress(ip, port), 3000);
                tried++;
                String[] r1 = recvUntil(sock, new String[]{"login", "password"},
                        new Pattern[]{LOGIN_PROMPT, PASS_PROMPT}, 2000);
                if ("login".equals(r1[0])) {
                    sendLine(sock, user);
                    String[] r2 = recvUntil(sock, new String[]{"password", "ready"},
                            new Pattern[]{PASS_PROMPT, SHELL_PROMPT}, 2000);
                    if ("password".equals(r2[0])) {
                        sendLine(sock, pw);
                    } else {
                        sendLine(sock, "");
                    }
                } else if ("password".equals(r1[0])) {
                    sendLine(sock, pw);
                } else {
                    continue;
                }
                String[] r3 = recvUntil(sock, new String[]{"bad", "ok"},
                        new Pattern[]{BAD_LOGIN, SHELL_PROMPT}, 3000);
                if ("ok".equals(r3[0])) {
                    ok = true;
                    hitUser = user;
                    hitPass = pw;
                    hitPrompt = lastLine(r3[1]);
                    break;
                }
            } catch (IOException e) {
                note = tried == 0 ? "port tidak terjangkau" : e.getMessage();
                break;
            } finally {
                closeQuietly(sock);
            }
        }
        if (!ok && (note == null || note.isEmpty())) {
            note = "tidak ada kredensial yang diterima saat ini";
        }
        try {
            res.put("ok", ok);
            res.put("user", hitUser);
            res.put("password", hitPass);
            res.put("prompt", hitPrompt);
            res.put("tried", tried);
            res.put("note", note != null ? note : "");
        } catch (JSONException ignored) {
        }
        return res;
    }

    // ---- Enable Telnet task --------------------------------------------------
    public static void runEnableTask(String ip, LogSink sink) {
        sink.write("Target: " + ip);
        if ("open".equals(portState(ip, 23, 2000))) {
            sink.write("Port 23 SUDAH terbuka. Langsung ke menu Uji Telnet / Uplink.");
            return;
        }
        sink.write("Port 23 masih tertutup. Ikuti di browser web admin (superadmin):");
        sink.write("  1) Buka http://" + ip + " -> login admin (password: menu Password)");
        sink.write("  2) Menu: Security > ACL Settings / LAN Service");
        sink.write("  3) Enable Telnet (LAN) lalu Apply.");
        sink.write("  Menunggu port 23 terbuka (maks 120 detik) ...");
        for (int i = 0; i < 40; i++) {
            if ("open".equals(portState(ip, 23, 2000))) {
                sink.write("  -> Port 23 TERBUKA. Lanjut ke Uji Telnet / Uplink.");
                return;
            }
            try {
                Thread.sleep(3000);
            } catch (InterruptedException e) {
                sink.write("  Dibatalkan.");
                return;
            }
        }
        sink.write("  Waktu habis. Setelah switch aktif di web admin, coba lagi.");
    }

    // ---- Uplink PON -> LAN via raw TCP telnet --------------------------------
    private static void sendCli(Socket sock, String cmd, LogSink sink) throws IOException {
        sink.write("> " + cmd);
        sendLine(sock, cmd);
        String[] out = recvUntil(sock, new String[]{"prompt"}, new Pattern[]{CLI_PROMPT}, 6000);
        if (out[1] != null && !out[1].trim().isEmpty()) {
            for (String line : out[1].trim().split("\\r?\\n")) {
                String t = line.trim();
                if (!t.isEmpty() && !t.equals(cmd)) {
                    sink.write("  " + t);
                }
            }
        }
    }

    public static void runUplinkTask(String ip, String lan, boolean revert,
                                     String mac, String user, String pass, LogSink sink) {
        String targetLan = (lan == null || lan.trim().isEmpty()) ? "ge0/4" : lan.trim();
        sink.write("Target: " + ip + ":23 | port LAN: " + targetLan
                + " | aksi: " + (revert ? "revert" : "apply"));

        String useUser = user != null ? user.trim() : "";
        String usePass = pass != null ? pass : "";
        if (useUser.isEmpty() || usePass.isEmpty()) {
            sink.write("Mencari kredensial pabrik perangkat (probe) ...");
            JSONObject p = probeTelnet(ip, 23, mac);
            if (!p.optBoolean("ok", false)) {
                sink.write("[error] kredensial tidak ditemukan otomatis (" + p.optString("note") + ")");
                sink.write("Isi User/Password telnet secara manual atau cek menu Password.");
                return;
            }
            useUser = p.optString("user");
            usePass = p.optString("password");
            sink.write("Login terdeteksi: " + useUser);
        }

        Socket sock = null;
        try {
            sock = new Socket();
            sock.connect(new InetSocketAddress(ip, 23), 5000);
            String[] r1 = recvUntil(sock, new String[]{"login", "password"},
                    new Pattern[]{LOGIN_PROMPT, PASS_PROMPT}, 5000);
            if ("login".equals(r1[0])) {
                sendLine(sock, useUser);
                String[] r2 = recvUntil(sock, new String[]{"password", "prompt"},
                        new Pattern[]{PASS_PROMPT, CLI_PROMPT}, 5000);
                if ("password".equals(r2[0])) {
                    sendLine(sock, usePass);
                }
            } else if ("password".equals(r1[0])) {
                sendLine(sock, usePass);
            } else {
                sink.write("[error] tidak ada prompt login (port 23 masih tertutup?)");
                return;
            }
            String[] r3 = recvUntil(sock, new String[]{"bad", "prompt"},
                    new Pattern[]{BAD_LOGIN, CLI_PROMPT}, 6000);
            if ("bad".equals(r3[0])) {
                sink.write("[error] login telnet ditolak.");
                return;
            }
            if ("".equals(r3[0])) {
                sink.write("[error] tidak ada prompt CLI setelah login.");
                return;
            }

            if (revert) {
                sink.write("REVERT: hapus route default lewat LAN, kembalikan ke PON ...");
                sendCli(sock, "configure terminal", sink);
                sendCli(sock, "no ip route 0.0.0.0 0.0.0.0 ethernet " + targetLan, sink);
                sendCli(sock, "write memory", sink);
            } else {
                sink.write("APPLY: uplink PON -> port LAN " + targetLan + " ...");
                sendCli(sock, "configure terminal", sink);
                sendCli(sock, "interface ethernet " + targetLan, sink);
                sendCli(sock, "no shutdown", sink);
                sendCli(sock, "ip address dhcp", sink);
                sendCli(sock, "exit", sink);
                sendCli(sock, "ip route 0.0.0.0 0.0.0.0 ethernet " + targetLan, sink);
                sendCli(sock, "write memory", sink);
            }
            sink.write("Verifikasi:");
            sendCli(sock, "show interface brief", sink);
            sendCli(sock, "show ip route", sink);
            try {
                sendLine(sock, "exit");
            } catch (IOException ignored) {
            }
            sink.write("[selesai]");
        } catch (IOException e) {
            sink.write("[error] koneksi gagal: " + e.getMessage());
        } finally {
            closeQuietly(sock);
        }
    }

    // ---- WAN / Bridge (buat/hapus/lihat WAN) via raw TCP telnet --------------
    // action = "show" | "add" | "del"
    // wtype  = "pppoe" | "dhcp" | "static" | "bridge"
    public static void runWanTask(String ip, String action, String wtype, String name,
                                  String vlan, String user, String pass, String ipa,
                                  String mask, String gw, String dns, String ports,
                                  String cmds, String mac, String teluser, String telpass,
                                  LogSink sink) {
        String wtypeL = (wtype == null) ? "pppoe" : wtype.trim().toLowerCase();
        String act = (action == null) ? "show" : action.trim();
        if (act.startsWith("wan_")) {
            act = act.substring(4);           // "wan_show" -> "show", dst
        }
        String wanName = (name == null || name.trim().isEmpty())
                ? "INTERNET_R_VID_" + clean(vlan) : name.trim();
        sink.write("Target: " + ip + ":23 | aksi: " + act
                + " | type: " + wtypeL + " | name: " + wanName);

        String useUser = teluser != null ? teluser.trim() : "";
        String usePass = telpass != null ? telpass : "";
        if (useUser.isEmpty() || usePass.isEmpty()) {
            sink.write("Mencari kredensial pabrik perangkat (probe) ...");
            JSONObject p = probeTelnet(ip, 23, mac);
            if (!p.optBoolean("ok", false)) {
                sink.write("[error] kredensial tidak ditemukan otomatis (" + p.optString("note") + ")");
                sink.write("Isi User/Password telnet secara manual atau cek menu Password.");
                return;
            }
            useUser = p.optString("user");
            usePass = p.optString("password");
            sink.write("Login terdeteksi: " + useUser);
        }

        Socket sock = null;
        try {
            sock = new Socket();
            sock.connect(new InetSocketAddress(ip, 23), 5000);
            String[] r1 = recvUntil(sock, new String[]{"login", "password"},
                    new Pattern[]{LOGIN_PROMPT, PASS_PROMPT}, 5000);
            if ("login".equals(r1[0])) {
                sendLine(sock, useUser);
                String[] r2 = recvUntil(sock, new String[]{"password", "prompt"},
                        new Pattern[]{PASS_PROMPT, CLI_PROMPT}, 5000);
                if ("password".equals(r2[0])) {
                    sendLine(sock, usePass);
                }
            } else if ("password".equals(r1[0])) {
                sendLine(sock, usePass);
            } else {
                sink.write("[error] tidak ada prompt login (port 23 masih tertutup?)");
                return;
            }
            String[] r3 = recvUntil(sock, new String[]{"bad", "prompt"},
                    new Pattern[]{BAD_LOGIN, CLI_PROMPT}, 6000);
            if ("bad".equals(r3[0])) {
                sink.write("[error] login telnet ditolak.");
                return;
            }
            if ("".equals(r3[0])) {
                sink.write("[error] tidak ada prompt CLI setelah login.");
                return;
            }

            if ("show".equals(act)) {
                sink.write("WAN: baca status ...");
                sendCli(sock, "show wan", sink);
                sendCli(sock, "show interface brief", sink);
            } else if ("del".equals(act)) {
                sink.write("WAN: hapus koneksi " + wanName + " ...");
                if (cmds != null && !cmds.trim().isEmpty()) {
                    sendCmdList(sock, cmds, true, sink);
                } else {
                    sendCli(sock, "configure terminal", sink);
                    sendCli(sock, "no wan " + wanName, sink);
                    sendCli(sock, "exit", sink);
                    sendCli(sock, "write memory", sink);
                    sendCli(sock, "show wan", sink);
                }
            } else {   // add / modify
                sink.write("WAN: buat koneksi type=" + wtypeL + " name=" + wanName + " ...");
                if (cmds != null && !cmds.trim().isEmpty()) {
                    sendCmdList(sock, cmds, true, sink);
                } else {
                    sendCli(sock, "configure terminal", sink);
                    if ("bridge".equals(wtypeL)) {
                        sendCli(sock, "interface wan 0/1 " + wanName, sink);
                        sendCli(sock, "service type bridge", sink);
                        sendCli(sock, "dispose wan " + wanName, sink);
                        sendCli(sock, "no nat", sink);
                    } else if ("pppoe".equals(wtypeL)) {
                        sendCli(sock, "interface wan 0/1 " + wanName, sink);
                        sendCli(sock, "service type internet", sink);
                        sendCli(sock, "protocol pppoe", sink);
                        if (clean(vlan).length() > 0 && !"0".equals(clean(vlan))) {
                            sendCli(sock, "vlan " + clean(vlan), sink);
                        }
                        sendCli(sock, "ppp username " + clean(user), sink);
                        sendCli(sock, "ppp password " + clean(pass), sink);
                    } else if ("dhcp".equals(wtypeL)) {
                        sendCli(sock, "interface wan 0/1 " + wanName, sink);
                        sendCli(sock, "service type internet", sink);
                        sendCli(sock, "protocol ipoe", sink);
                        sendCli(sock, "ip address dhcp", sink);
                        if (clean(vlan).length() > 0 && !"0".equals(clean(vlan))) {
                            sendCli(sock, "vlan " + clean(vlan), sink);
                        }
                    } else if ("static".equals(wtypeL)) {
                        sendCli(sock, "interface wan 0/1 " + wanName, sink);
                        sendCli(sock, "service type internet", sink);
                        sendCli(sock, "protocol ipoe", sink);
                        sendCli(sock, "ip address " + clean(ipa) + " " + clean(mask), sink);
                        if (clean(gw).length() > 0) {
                            sendCli(sock, "ip route 0.0.0.0 0.0.0.0 " + clean(gw), sink);
                        }
                        if (clean(dns).length() > 0) {
                            sendCli(sock, "dns server " + clean(dns), sink);
                        }
                        if (clean(vlan).length() > 0 && !"0".equals(clean(vlan))) {
                            sendCli(sock, "vlan " + clean(vlan), sink);
                        }
                    } else {
                        sink.write("type wan tidak dikenal: " + wtypeL + " (pakai pppoe)");
                        sendCli(sock, "interface wan 0/1 " + wanName, sink);
                    }
                    // bind port LAN (comma list "ge0/1,ge0/2")
                    if (ports != null && !ports.trim().isEmpty()) {
                        for (String p : ports.split(",")) {
                            String p2 = p.trim();
                            if (!p2.isEmpty()) {
                                sendCli(sock, "lan bindport " + p2, sink);
                            }
                        }
                    }
                    sendCli(sock, "exit", sink);
                    sendCli(sock, "write memory", sink);   // PERMANEN
                }
                sink.write("Verifikasi:");
                sendCli(sock, "show wan", sink);
                sendCli(sock, "show interface brief", sink);
            }
            try {
                sendLine(sock, "exit");
            } catch (IOException ignored) {
            }
            if ("show".equals(act)) {
                sink.write("[selesai] Selesai membaca status WAN (read-only).");
            } else if ("del".equals(act)) {
                sink.write("[selesai] WAN dihapus dan disimpan permanen.");
            } else {
                sink.write("[selesai] Konfigurasi WAN sudah disimpan permanen.");
            }
        } catch (IOException e) {
            sink.write("[error] koneksi gagal: " + e.getMessage());
        } finally {
            closeQuietly(sock);
        }
    }

    private static String clean(String s) {
        return s == null ? "" : s.trim();
    }

    // Kirim daftar perintah CLI (tiap baris 1 perintah); pastikan write memory di akhir.
    private static void sendCmdList(Socket sock, String cmds, boolean forceWrite,
                                    LogSink sink) throws IOException {
        boolean haveWrite = false;
        for (String line : cmds.split("\n")) {
            String c = line.trim();
            if (c.isEmpty()) {
                continue;
            }
            sendCli(sock, c, sink);
            if (c.toLowerCase().contains("write memory")) {
                haveWrite = true;
            }
        }
        if (forceWrite && !haveWrite) {
            sendCli(sock, "write memory", sink);
        }
    }
}
