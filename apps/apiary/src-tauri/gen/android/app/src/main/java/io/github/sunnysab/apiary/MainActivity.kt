package io.github.sunnysab.apiary

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import java.io.File
import java.net.URLConnection
import org.json.JSONObject

/**
 * 唯一的界面进程 Activity：一个全屏 WebView 加载打包的前端产物。
 *
 * 安全区只在这里处理一次——inset 变成 WebView 父容器的 padding，WebView 的 viewport
 * 因此落在安全区内侧，页面里的 `env(safe-area-inset-*)` 恒为 0，不会与原生内边距叠加。
 *
 * `window.__apiary` 由 [ShellBridge] 注入，形状与前端 `ApiaryBridge` 契约一致：
 * `invoke` 目前一律返回结构化的 `NOT_CONNECTED`，真实 RPC 由 bee-node 的嵌入入口补上；
 * 这里不产生任何演示数据。
 *
 * VPN 授权只能从 Activity 发起，因此授权流程留在本进程；隧道本身始终活在 `:bee` 进程。
 */
class MainActivity : ComponentActivity() {

    private lateinit var webView: WebView
    private lateinit var root: FrameLayout
    private lateinit var assetLoader: WebViewAssetLoader

    /** 最近一次收到的 VPN 状态；WebView 重建或页面加载完成时补发。 */
    @Volatile
    private var vpnState: String = IDLE_STATE

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val payload = intent?.getStringExtra(BeeVpnService.EXTRA_STATE) ?: return
            vpnState = payload
            deliver("vpn.state", payload)
        }
    }

    /** 通知权限只自动申请一次；被拒后不再骚扰，隧道照常启动。 */
    private var askedForNotifications = false

    /** `VpnService.prepare()` 的授权结果：同意才拉起隧道。 */
    private val consent = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            requestNotificationsThenStart()
        } else {
            vpnState = unauthorizedState()
            deliver("vpn.state", vpnState)
        }
    }

    /**
     * 通知权限（Android 13+ 是运行时权限）。
     *
     * 没有它常驻通知不可见，但前台服务本身仍然合法；因此拒绝后继续启动隧道。
     */
    private val notifications = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        // 拒绝也不阻断：通知不可见不影响前台服务本身的合法性。
        startTunnelNow()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // targetSdk 35+ 已是强制 edge-to-edge：系统栏透明，留白全部由 inset 处理。
        WindowCompat.setDecorFitsSystemWindows(window, false)

        root = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(MATCH, MATCH)
        }
        webView = WebView(this).apply {
            layoutParams = ViewGroup.LayoutParams(MATCH, MATCH)
            setBackgroundColor(Color.TRANSPARENT)
        }
        root.addView(webView)
        setContentView(root)

        applyInsets()
        configureWebView()
        loadFrontend()
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() = handleBack()
            },
        )

        ContextCompat.registerReceiver(
            this,
            stateReceiver,
            IntentFilter(BeeVpnService.ACTION_STATE),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        webView.post { refreshState() }
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(stateReceiver) }
        webView.destroy()
        super.onDestroy()
    }

    /**
     * 唯一的 inset 处理点：系统栏与刘海变成父容器的内边距。
     *
     * `CONSUMED` 阻止 inset 继续向 WebView 分发，WebKit 因此不会在页面里再算一遍安全区。
     */
    private fun applyInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
            WindowInsetsCompat.CONSUMED
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            setSupportZoom(false)
            builtInZoomControls = false
            displayZoomControls = false
            mediaPlaybackRequiresUserGesture = true
            mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
        }
        webView.addJavascriptInterface(ShellBridge(), "AndroidApiary")

        // 前端产物挂在虚拟 https 源下：vite 产出的绝对路径 /assets/* 可以解析，
        // 同时不必打开 allowFileAccess；未知路径回退到 index.html，支持页内深链刷新。
        assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/", AssetPathHandler())
            .build()

        webView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest,
            ): WebResourceResponse? = assetLoader.shouldInterceptRequest(request.url)

            override fun onPageStarted(view: WebView, url: String?, favicon: android.graphics.Bitmap?) {
                injectBridge(view)
            }

            override fun onPageFinished(view: WebView, url: String?) {
                injectBridge(view)
                deliver("vpn.state", vpnState)
            }
        }
    }

    private fun loadFrontend() {
        if (!assetExists("index.html")) {
            webView.loadDataWithBaseURL(null, MISSING_FRONTEND, "text/html", "utf-8", null)
            return
        }
        webView.loadUrl("$ASSET_ORIGIN/index.html")
    }

    private fun assetExists(name: String): Boolean = runCatching { assets.open(name).use { true } }
        .getOrDefault(false)

    /** 注入 `window.__apiary`；重复注入时保留页面已注册的订阅者。 */
    private fun injectBridge(view: WebView) {
        view.evaluateJavascript(BRIDGE_SCRIPT, null)
    }

    /** 把事件推给页面；页面尚未定义订阅者时静默丢弃。 */
    private fun deliver(type: String, payload: String) {
        val script = "window.__apiaryDispatch && window.__apiaryDispatch(${quote(type)}, ${quote(payload)});"
        runCatching { webView.evaluateJavascript(script, null) }
    }

    /** 返回键先交给页面历史；退到底再交还系统。 */
    private fun handleBack() {
        if (webView.canGoBack()) webView.goBack() else finish()
    }

    /**
     * 请求授权（如需要）并启动隧道；界面侧的唯一入口。
     *
     * `prepare` 返回 `null` 表示已有授权，直接启动服务；否则交给系统弹窗，结果在
     * [consent] 里处理。
     */
    fun requestTunnel() {
        val intent = VpnService.prepare(this)
        if (intent == null) {
            requestNotificationsThenStart()
        } else {
            consent.launch(intent)
        }
    }

    /**
     * Android 13+ 的通知权限顺带申请一次；无论结果如何都会启动隧道，因为通知不可见
     * 不影响前台服务本身的合法性。
     */
    private fun requestNotificationsThenStart() {
        val needsPermission = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        if (needsPermission && !askedForNotifications) {
            askedForNotifications = true
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        startTunnelNow()
    }

    private fun startTunnelNow() {
        runCatching { BeeVpnService.start(this) }.onFailure {
            vpnState = """{"state":"failed","message":"无法启动 VPN 服务，请重新尝试"}"""
            deliver("vpn.state", vpnState)
        }
    }

    /** 读取最近状态：优先读服务落盘的文件，再退回本次会话的内存值。 */
    private fun refreshState() {
        val persisted = runCatching { File(filesDir, BeeVpnService.STATE_FILE).readText() }
            .getOrNull()
        if (!persisted.isNullOrBlank()) vpnState = persisted
        deliver("vpn.state", vpnState)
    }

    /**
     * 资产路径处理器：把 URL 路径映射到 apk 资产。
     *
     * 找不到的路径回退到 `index.html`，让前端路由的深链在刷新后仍能进入应用外壳；
     * MIME 由文件扩展名推断，WebView 不会因为缺失 Content-Type 拒绝执行模块脚本。
     */
    private inner class AssetPathHandler : WebViewAssetLoader.PathHandler {
        override fun handle(path: String): WebResourceResponse? {
            val name = path.removePrefix("/").ifEmpty { "index.html" }
            return open(name) ?: open("index.html")
        }

        private fun open(name: String): WebResourceResponse? {
            if (!assetExists(name)) return null
            val type = URLConnection.guessContentTypeFromName(name) ?: when {
                name.endsWith(".js") || name.endsWith(".mjs") -> "text/javascript"
                name.endsWith(".css") -> "text/css"
                name.endsWith(".html") -> "text/html"
                name.endsWith(".svg") -> "image/svg+xml"
                name.endsWith(".json") -> "application/json"
                else -> "application/octet-stream"
            }
            return WebResourceResponse(type, "utf-8", assets.open(name))
        }
    }

    /**
     * 供页面调用的同步接口；返回值是 JSON 字符串，JS 侧包成 Promise。
     *
     * 方法只读本进程状态或转成一次 Intent，不做 RPC。`invoke` 明确返回
     * `NOT_CONNECTED`，让界面显示既有的「未连接节点」，而不是空数据。
     */
    inner class ShellBridge {
        @JavascriptInterface
        fun invoke(method: String, params: String): String = JSONObject().apply {
            put("ok", false)
            put(
                "error",
                JSONObject().apply {
                    put("code", "NOT_CONNECTED")
                    put("message", "未连接节点")
                    put("retryable", false)
                    put("method", method)
                },
            )
        }.toString()

        @JavascriptInterface
        fun info(): String = JSONObject().apply {
            put("ok", true)
            put(
                "result",
                JSONObject().apply {
                    put("version", BuildConfig.VERSION_NAME)
                    put("socket", "android:main")
                    put("nodeLibrary", NativeBridge.isAvailable)
                    put("vpn", JSONObject(vpnState))
                },
            )
        }.toString()

        @JavascriptInterface
        fun vpnState(): String = JSONObject().apply {
            put("ok", true)
            put("result", JSONObject(vpnState))
        }.toString()

        /** 界面的「连接」按钮：走授权流程后启动隧道。 */
        @JavascriptInterface
        fun startTunnel(): String {
            runOnUiThread { requestTunnel() }
            return ack()
        }

        /** 停止隧道；不撤销授权，下次启动不再弹窗。 */
        @JavascriptInterface
        fun stopTunnel(): String {
            BeeVpnService.stop(this@MainActivity)
            return ack()
        }

        private fun ack(): String = JSONObject().apply { put("ok", true) }.toString()
    }

    private companion object {
        const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT

        /** 虚拟源：由 [WebViewAssetLoader] 提供，永远不出网。 */
        const val ASSET_ORIGIN = "https://appassets.androidplatform.net"

        /** 未跑过服务时的初始状态；与 `BeeVpnService.State.Idle` 的 JSON 一致。 */
        const val IDLE_STATE = """{"state":"idle","message":"已停止"}"""

        const val MISSING_FRONTEND = """
            <!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
            <body style="margin:0;font:14px system-ui;padding:24px;line-height:1.6">
            <h1 style="font-size:16px;margin:0 0 8px">缺少前端产物</h1>
            <p>请先在 <code>apps/apiary</code> 运行 <code>pnpm build</code>，再重新构建 APK。</p>
            </body>
        """

        val BRIDGE_SCRIPT = """
            (function () {
              if (window.__apiary && window.__apiary.android === true) return;
              var listeners = [];
              function parse(text) {
                try { return JSON.parse(text); } catch (error) { return null; }
              }
              function call(name, args) {
                return new Promise(function (resolve, reject) {
                  var raw;
                  try {
                    raw = window.AndroidApiary[name].apply(window.AndroidApiary, args || []);
                  } catch (error) {
                    reject({ code: 'BRIDGE_ERROR', message: String(error), retryable: false });
                    return;
                  }
                  var parsed = parse(raw);
                  if (!parsed) { reject({ code: 'BRIDGE_ERROR', message: '桥没有返回 JSON', retryable: false }); return; }
                  if (parsed.ok === false) {
                    reject(parsed.error || { code: 'BRIDGE_ERROR', message: '桥调用失败', retryable: false });
                    return;
                  }
                  resolve(parsed.result);
                });
              }
              window.__apiaryDispatch = function (type, payload) {
                var event = { type: type, payload: parse(payload) };
                listeners.slice().forEach(function (listener) {
                  try { listener(event); } catch (error) { void error; }
                });
              };
              window.__apiary = {
                android: true,
                invoke: function (method, params) {
                  return call('invoke', [method, JSON.stringify(params || {})]);
                },
                info: function () { return call('info', []); },
                vpnState: function () { return call('vpnState', []); },
                start: function () { return call('startTunnel', []).then(function () { return true; }); },
                stop: function () { return call('stopTunnel', []).then(function () { return true; }); },
                subscribe: function (listener) {
                  listeners.push(listener);
                  return function () {
                    var at = listeners.indexOf(listener);
                    if (at >= 0) listeners.splice(at, 1);
                  };
                }
              };
              window.dispatchEvent(new Event("apiary-ready"));
            })();
        """.trimIndent()

        fun quote(value: String): String = JSONObject.quote(value)

        /** 授权被拒时的状态快照；只用于本进程内存。 */
        fun unauthorizedState(): String = JSONObject().apply {
            put("state", "unauthorized")
            put("message", "未授予 VPN 授权")
        }.toString()
    }
}
