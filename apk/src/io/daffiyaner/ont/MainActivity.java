package io.daffiyaner.ont;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.WebView;
import android.webkit.WebSettings;
import android.webkit.WebViewClient;
import android.webkit.JavascriptInterface;
import android.widget.Toast;
import android.content.Intent;
import android.graphics.drawable.ColorDrawable;

public class MainActivity extends Activity {
    private WebView wv;
    private static final String BASE = "http://127.0.0.1:8080";

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setBackgroundDrawable(new ColorDrawable(0xFF071B42));
        wv = new WebView(this);
        WebSettings s = wv.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowFileAccessFromFileURLs(true);
        s.setAllowUniversalAccessFromFileURLs(true);
        wv.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {
                return false;
            }
        });

        wv.addJavascriptInterface(new Bridge(), "Daffi");
        setContentView(wv);
        wv.loadUrl("file:///android_asset/index.html");
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            public void run() { checkServer(); }
        }, 1400);
    }

    private void checkServer() {
        wv.evaluateJavascript(
            "(function(){var x=new XMLHttpRequest();x.open('GET','" + BASE + "/api/info',true);" +
            "x.timeout=1500;x.onload=function(){Daffi.onServer(x.status==200);};" +
            "x.ontimeout=function(){Daffi.onServer(false);};" +
            "x.onerror=function(){Daffi.onServer(false);};x.send();})();", null);
    }

    class Bridge {
        @JavascriptInterface
        public void onServer(final boolean up) {
            runOnUiThread(new Runnable() {
                public void run() {
                    if (up) { wv.loadUrl(BASE + "/"); }
                    else {
                        wv.evaluateJavascript(
                            "try{document.getElementById('sv').textContent='Server: PADAM - nyalakan di Termux';}catch(e){}",
                            null);
                    }
                }
            });
        }

        @JavascriptInterface
        public void openLive() { runOnUiThread(new Runnable() { public void run() { wv.loadUrl(BASE + "/"); } }); }

        @JavascriptInterface
        public void tryTermux() {
            runOnUiThread(new Runnable() { public void run() { startTermux(); } });
        }
    }

    private void startTermux() {
        try {
            Intent i = new Intent("com.termux.RUN_COMMAND");
            i.setClassName("com.termux", "com.termux.app.RunCommandService");
            i.putExtra("com.termux.RUN_COMMAND_PATH",
                       "/data/data/com.termux/files/usr/bin/bash");
            i.putExtra("com.termux.RUN_COMMAND_ARGUMENTS",
                new String[]{"-lc","cd ~/fiberhome-ontctl 2>/dev/null || cd ~/FiberHome-HG6145F1-Password-Generator/ont-inspector; python3 ont-web.py --host 127.0.0.1 --port 8080 &"});
            i.putExtra("com.termux.RUN_COMMAND_BACKGROUND", true);
            startService(i);
            Toast.makeText(this, "Perintah dikirim ke Termux...", Toast.LENGTH_LONG).show();
            new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
                public void run() { checkServer(); }
            }, 3000);
        } catch (Exception e) {
            Toast.makeText(this, "Termux belum dipasang / belum diizinkan", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onBackPressed() {
        if (wv.canGoBack()) { wv.goBack(); }
        else { super.onBackPressed(); }
    }
}
