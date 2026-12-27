package io.daffiyaner.ont;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.drawable.ColorDrawable;
import android.net.DhcpInfo;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

public class MainActivity extends Activity {
    private static final int REQ_PICK_CONFIG = 1001;
    private static final int MAX_UPLOAD_BYTES = 8 * 1024 * 1024;

    private WebView wv;
    private final ExecutorService exec = Executors.newCachedThreadPool();
    private final Map<String, TaskState> tasks = new ConcurrentHashMap<String, TaskState>();
    private final AtomicInteger taskSeq = new AtomicInteger(0);

    private static class TaskState {
        final String name;
        final List<String> lines = new ArrayList<String>();
        volatile boolean done = false;

        TaskState(String name) {
            this.name = name;
        }

        synchronized void write(String line) {
            lines.add(line != null ? line : "");
            if (lines.size() > 400) {
                lines.subList(0, lines.size() - 400).clear();
            }
        }

        synchronized JSONObject toJson() {
            JSONObject obj = new JSONObject();
            StringBuilder sb = new StringBuilder();
            int start = Math.max(0, lines.size() - 120);
            for (int i = start; i < lines.size(); i++) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(lines.get(i));
            }
            try {
                obj.put("name", name);
                obj.put("done", done);
                obj.put("log", sb.toString());
            } catch (JSONException ignored) {
            }
            return obj;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setBackgroundDrawable(new ColorDrawable(0xFF071B42));

        wv = new WebView(this);
        wv.setBackgroundColor(0xFF071B42);
        WebSettings s = wv.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);

        wv.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {
                if (url != null && url.startsWith("file:///android_asset/")) {
                    return false;
                }
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                } catch (Exception ignored) {
                }
                return true;
            }
        });

        wv.addJavascriptInterface(new Bridge(), "Daffi");
        setContentView(wv);
        wv.loadUrl("file:///android_asset/index.html");
    }

    private String startTask(final String name, final RunnableWithSink body) {
        final String key = System.currentTimeMillis() + "-" + taskSeq.incrementAndGet();
        final TaskState state = new TaskState(name);
        tasks.put(key, state);
        exec.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    body.run(new OntEngine.LogSink() {
                        @Override
                        public void write(String line) {
                            state.write(line);
                        }
                    });
                } catch (Exception e) {
                    state.write("[error] " + e.getMessage());
                } finally {
                    state.done = true;
                }
            }
        });
        return key;
    }

    private interface RunnableWithSink {
        void run(OntEngine.LogSink sink);
    }

    private void emitJs(final String fnName, final String arg1, final String jsonPayload) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (wv == null) {
                    return;
                }
                String js;
                if (arg1 != null) {
                    js = "window." + fnName + " && window." + fnName + "("
                            + JSONObject.quote(arg1) + "," + JSONObject.quote(jsonPayload) + ");";
                } else {
                    js = "window." + fnName + " && window." + fnName + "("
                            + JSONObject.quote(jsonPayload) + ");";
                }
                wv.evaluateJavascript(js, null);
            }
        });
    }

    private String detectGatewayIp() {
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                DhcpInfo dhcp = wm.getDhcpInfo();
                if (dhcp != null && dhcp.gateway != 0) {
                    int g = dhcp.gateway;
                    return (g & 0xFF) + "." + ((g >>> 8) & 0xFF) + "."
                            + ((g >>> 16) & 0xFF) + "." + ((g >>> 24) & 0xFF);
                }
            }
        } catch (Exception ignored) {
        }
        return "192.168.1.1";
    }

    private JSONObject errorJson(String msg) {
        JSONObject o = new JSONObject();
        try {
            o.put("error", msg);
        } catch (JSONException ignored) {
        }
        return o;
    }

    private String queryFileName(Uri uri) {
        Cursor c = null;
        try {
            c = getContentResolver().query(uri, null, null, null, null);
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String n = c.getString(idx);
                    if (n != null && !n.trim().isEmpty()) {
                        return n.trim();
                    }
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (c != null) {
                c.close();
            }
        }
        String last = uri.getLastPathSegment();
        return last != null && !last.isEmpty() ? last : "config.bin";
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_PICK_CONFIG) {
            return;
        }
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            emitJs("__onDecodeResult", null, errorJson("Pemilihan file dibatalkan.").toString());
            return;
        }
        final Uri uri = data.getData();
        exec.execute(new Runnable() {
            @Override
            public void run() {
                InputStream is = null;
                try {
                    String name = queryFileName(uri);
                    is = getContentResolver().openInputStream(uri);
                    if (is == null) {
                        emitJs("__onDecodeResult", null, errorJson("Gagal membuka file.").toString());
                        return;
                    }
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int r;
                    while ((r = is.read(buf)) != -1) {
                        if (baos.size() + r > MAX_UPLOAD_BYTES) {
                            emitJs("__onDecodeResult", null,
                                    errorJson("File terlalu besar (maks 8 MB).").toString());
                            return;
                        }
                        baos.write(buf, 0, r);
                    }
                    JSONObject decoded = OntEngine.decodeConfig(baos.toByteArray(), name);
                    emitJs("__onDecodeResult", null, decoded.toString());
                } catch (Exception e) {
                    emitJs("__onDecodeResult", null,
                            errorJson("Gagal decode: " + e.getMessage()).toString());
                } finally {
                    if (is != null) {
                        try {
                            is.close();
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
        });
    }

    @Override
    public void onBackPressed() {
        if (wv != null && wv.canGoBack()) {
            wv.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        exec.shutdownNow();
        super.onDestroy();
    }

    private class Bridge {
        @JavascriptInterface
        public String getInfo() {
            JSONObject obj = new JSONObject();
            try {
                obj.put("app", "DAFFIYANER ONT Controller");
                obj.put("mode", "STANDALONE");
                obj.put("android", Build.VERSION.RELEASE);
                obj.put("gateway", detectGatewayIp());
                obj.put("time", new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date()));
                obj.put("ok", true);
            } catch (JSONException ignored) {
            }
            return obj.toString();
        }

        @JavascriptInterface
        public void runAction(final String reqId, final String jsonPayload) {
            exec.execute(new Runnable() {
                @Override
                public void run() {
                    JSONObject out;
                    try {
                        JSONObject data = new JSONObject(jsonPayload != null ? jsonPayload : "{}");
                        String action = data.optString("action", "");
                        final String ip = data.optString("ip", "192.168.1.1").trim();

                        if ("detect".equals(action)) {
                            out = OntEngine.detectOnt(ip);
                        } else if ("pass".equals(action)) {
                            out = OntEngine.actionPass(data.optString("mac", ""));
                        } else if ("probe".equals(action)) {
                            out = OntEngine.probeTelnet(ip, 23, data.optString("mac", ""));
                        } else if ("decodeHex".equals(action)) {
                            String hex = data.optString("hex", "").trim();
                            String plain = OntEngine.tryPasswordDecode(hex);
                            out = new JSONObject();
                            out.put("ok", !plain.isEmpty());
                            out.put("hex", hex);
                            out.put("plain", plain);
                        } else if ("enable".equals(action) || "uplink".equals(action)) {
                            if (!data.optBoolean("consent", false)) {
                                out = errorJson("centang dulu: perangkat ini milik saya");
                                out.put("need_consent", true);
                            } else if ("enable".equals(action)) {
                                String task = startTask("enable-telnet", new RunnableWithSink() {
                                    @Override
                                    public void run(OntEngine.LogSink sink) {
                                        OntEngine.runEnableTask(ip, sink);
                                    }
                                });
                                out = new JSONObject();
                                out.put("task", task);
                            } else {
                                final String lan = data.optString("lan", "ge0/4");
                                final boolean revert = data.optBoolean("revert", false);
                                final String mac = data.optString("mac", "");
                                final String user = data.optString("user", "");
                                final String pass = data.optString("pass", "");
                                String task = startTask("uplink-" + (revert ? "revert" : "apply"),
                                        new RunnableWithSink() {
                                            @Override
                                            public void run(OntEngine.LogSink sink) {
                                                OntEngine.runUplinkTask(ip, lan, revert, mac, user, pass, sink);
                                            }
                                        });
                                out = new JSONObject();
                                out.put("task", task);
                            }
                        } else if ("wan_show".equals(action) || "wan_add".equals(action)
                                || "wan_del".equals(action)) {
                            if (!data.optBoolean("consent", false)) {
                                out = errorJson("centang dulu: perangkat ini milik saya");
                                out.put("need_consent", true);
                            } else {
                                final String wact = action;
                                final String wtype = data.optString("wtype", "pppoe");
                                final String wname = data.optString("name", "");
                                final String wvlan = data.optString("vlan", "");
                                final String wuser = data.optString("user", "");
                                final String wpass = data.optString("pass", "");
                                final String wip = data.optString("ipa", "");
                                final String wmask = data.optString("mask", "");
                                final String wgw = data.optString("gw", "");
                                final String wdns = data.optString("dns", "");
                                final String wports = data.optString("ports", "");
                                final String wcmds = data.optString("cmds", "");
                                final String mac = data.optString("mac", "");
                                final String teluser = data.optString("teluser", "");
                                final String telpass = data.optString("telpass", "");
                                String taskLabel = "wan-" + (wact.contains("show") ? "show"
                                        : wact.contains("del") ? "del" : wtype);
                                String task = startTask(taskLabel, new RunnableWithSink() {
                                    @Override
                                    public void run(OntEngine.LogSink sink) {
                                        OntEngine.runWanTask(ip, wact, wtype, wname, wvlan, wuser,
                                                wpass, wip, wmask, wgw, wdns, wports, wcmds,
                                                mac, teluser, telpass, sink);
                                    }
                                });
                                out = new JSONObject();
                                out.put("task", task);
                            }
                        } else {
                            out = errorJson("aksi tak dikenal: " + action);
                        }
                    } catch (Exception e) {
                        out = errorJson(e.getMessage() != null ? e.getMessage() : "kesalahan internal");
                    }
                    emitJs("__onNativeResult", reqId, out.toString());
                }
            });
        }

        @JavascriptInterface
        public String pollTask(String key) {
            TaskState t = key != null ? tasks.get(key) : null;
            return t != null ? t.toJson().toString() : errorJson("task tidak ada").toString();
        }

        @JavascriptInterface
        public void pickConfigFile() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                        intent.setType("*/*");
                        intent.addCategory(Intent.CATEGORY_OPENABLE);
                        startActivityForResult(Intent.createChooser(intent, "Pilih file config backup"),
                                REQ_PICK_CONFIG);
                    } catch (Exception e) {
                        emitJs("__onDecodeResult", null,
                                errorJson("Gagal membuka pemilih file: " + e.getMessage()).toString());
                    }
                }
            });
        }
    }
}
