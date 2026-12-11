package org.dune.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import androidx.core.content.ContextCompat
import go.Seq
import io.nekohasekai.libbox.BoxService
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification as BoxNotification
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import org.dune.client.MainActivity
import org.dune.client.R
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaNetworkInterface
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

class DuneVpnService : VpnService(), PlatformInterface, CommandServerHandler {
    @Volatile private var commandServer: CommandServer? = null
    @Volatile private var boxService: BoxService? = null
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private val worker = Executors.newSingleThreadExecutor()
    private var connectivity: ConnectivityManager? = null
    private var defaultCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        Seq.setContext(applicationContext)
        connectivity = getSystemService(ConnectivityManager::class.java)
        instance = this
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            requestStop(this)
            return START_NOT_STICKY
        }
        val requestId = intent?.getLongExtra(EXTRA_REQUEST_ID, 0) ?: 0
        val request = activeRequest(requestId)
        if (request == null) {
            // A delayed intent from an older generation must not stop a newer
            // service instance. stopSelf(startId) only stops if this is still
            // the most recent start request delivered by Android.
            stopSelf(startId)
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification(getString(R.string.vpn_connecting)))
        worker.execute { startBox(request, startId) }
        return START_STICKY
    }

    private fun startBox(request: StartRequest, startId: Int) {
        try {
            closeBox()
            ensureActive(request)
            applyEnvironment(request.environment)
            prepareCoreAssets()
            ensureActive(request)
            val routerDir = File(filesDir, "router")
            val setup = SetupOptions().apply {
                basePath = filesDir.absolutePath
                workingPath = routerDir.absolutePath
                tempPath = cacheDir.absolutePath
                fixAndroidStack = Build.VERSION.SDK_INT < 29
            }
            Libbox.setup(setup)
            Libbox.registerLocalDNSTransport(resolver)
            Libbox.setLocale(resources.configuration.locales[0].toLanguageTag())
            // maxLines=0 would discard the engine log buffer entirely,
            // leaving startup failures with no diagnostics at all.
            val server = CommandServer(this, 800)
            commandServer = server
            val service = Libbox.newService(withTun(request.config), this)
            boxService = service
            server.setService(service)
            ensureActive(request)
            // CommandServer.start() only opens the command socket; the
            // box itself (tun, APIs, outbounds) starts via BoxService.
            service.start()
            ensureActive(request)
            server.start()
            ensureActive(request)
            updateNotification(getString(R.string.vpn_protected))
            completeStart(request, null)
        } catch (error: Throwable) {
            if (isActive(request)) Log.e(TAG, "Unable to start router", error)
            closeBox()
            completeStart(request, error)
            stopSelf(startId)
        }
    }

    private fun applyEnvironment(environment: String) {
        if (environment.isBlank()) return
        val values = JSONObject(environment)
        for (key in values.keys()) {
            if (!ENV_NAME.matches(key)) throw IllegalArgumentException("invalid runtime environment name")
            Os.setenv(key, values.getString(key), true)
        }
    }

    private fun withTun(config: String): String {
        val root = JSONObject(config)
        modernizeLegacyConfig(root)
        val inbounds = root.optJSONArray("inbounds") ?: JSONArray().also { root.put("inbounds", it) }
        val filtered = JSONArray()
        for (index in 0 until inbounds.length()) {
            val inbound = inbounds.optJSONObject(index) ?: continue
            if (inbound.optString("tag") != "dune-tun") filtered.put(inbound)
        }
        val tun = JSONObject()
            .put("type", "tun").put("tag", "dune-tun").put("interface_name", "dune0")
            .put("address", JSONArray().put("172.19.0.1/30")).put("mtu", 9000)
            .put("auto_route", true).put("strict_route", true).put("stack", "system")
            // The Xray child and all libbox upstream sockets belong to this UID.
            // Excluding it prevents remote connections from recursively entering dune0.
            .put("exclude_package", JSONArray().put(packageName))
        filtered.put(tun)
        root.put("inbounds", filtered)

        val route = root.optJSONObject("route") ?: JSONObject().also { root.put("route", it) }
        val rules = route.optJSONArray("rules") ?: JSONArray()
        val updatedRules = JSONArray()
        updatedRules.put(JSONObject().put("inbound", "dune-tun").put("action", "sniff"))
        for (index in 0 until rules.length()) updatedRules.put(rules.get(index))
        route.put("rules", updatedRules)

        val stats = root.optJSONObject("experimental")?.optJSONObject("v2ray_api")?.optJSONObject("stats")
        if (stats != null) {
            val measured = stats.optJSONArray("inbounds")
                ?: JSONArray().also { stats.put("inbounds", it) }
            if ((0 until measured.length()).none { measured.optString(it) == "dune-tun" }) {
                measured.put("dune-tun")
            }
        }
        return root.toString()
    }

    private fun modernizeLegacyConfig(root: JSONObject) {
        val route = root.optJSONObject("route") ?: JSONObject().also { root.put("route", it) }
        val originalRules = route.optJSONArray("rules") ?: JSONArray()
        val migrationRules = JSONArray()
        val inbounds = root.optJSONArray("inbounds") ?: JSONArray()
        for (index in 0 until inbounds.length()) {
            val inbound = inbounds.optJSONObject(index) ?: continue
            val tag = inbound.optString("tag")
            if (inbound.has("domain_strategy")) {
                val strategy = inbound.remove("domain_strategy")
                if (tag.isBlank() || strategy !is String) throw IllegalArgumentException("invalid legacy domain_strategy")
                migrationRules.put(JSONObject().put("inbound", tag).put("action", "resolve").put("strategy", strategy))
            }
            val sniff = inbound.optBoolean("sniff", false)
            val timeout = inbound.opt("sniff_timeout")
            if (inbound.optBoolean("sniff_override_destination", false)) {
                throw IllegalArgumentException("sniff_override_destination is not supported by this core")
            }
            inbound.remove("sniff")
            inbound.remove("sniff_timeout")
            inbound.remove("sniff_override_destination")
            if (sniff) {
                if (tag.isBlank()) throw IllegalArgumentException("a sniffing inbound requires a tag")
                val action = JSONObject().put("inbound", tag).put("action", "sniff")
                if (timeout != null) action.put("timeout", timeout)
                migrationRules.put(action)
            }
        }

        val blockTags = mutableSetOf<String>()
        val dnsTags = mutableSetOf<String>()
        val outbounds = root.optJSONArray("outbounds") ?: JSONArray()
        val retained = JSONArray()
        for (index in 0 until outbounds.length()) {
            val outbound = outbounds.optJSONObject(index) ?: continue
            val tag = outbound.optString("tag")
            when (outbound.optString("type")) {
                "block" -> blockTags.add(tag)
                "dns" -> dnsTags.add(tag)
                else -> retained.put(outbound)
            }
        }
        root.put("outbounds", retained)
        val final = route.optString("final")
        if (blockTags.contains(final) || dnsTags.contains(final)) {
            throw IllegalArgumentException("legacy special outbound cannot be used as route final")
        }
        for (index in 0 until originalRules.length()) {
            val rule = originalRules.optJSONObject(index) ?: continue
            val outbound = rule.optString("outbound")
            if (blockTags.contains(outbound)) {
                rule.remove("outbound")
                rule.put("action", "reject")
            } else if (dnsTags.contains(outbound)) {
                rule.remove("outbound")
                rule.put("action", "hijack-dns")
            }
        }
        val combined = JSONArray()
        for (index in 0 until migrationRules.length()) combined.put(migrationRules.get(index))
        for (index in 0 until originalRules.length()) combined.put(originalRules.get(index))
        route.put("rules", combined)
    }

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) throw IllegalStateException("VPN consent is required")
        closeTunnel()
        val builder = Builder().setSession("Dune").setMtu(options.getMTU()).setBlocking(true)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        copyPrefixes(options.getInet4Address()) { address, prefix -> builder.addAddress(address, prefix) }
        copyPrefixes(options.getInet6Address()) { address, prefix -> builder.addAddress(address, prefix) }
        if (options.getAutoRoute()) {
            val dnsServers = options.getDNSServerAddress()?.value.orEmpty()
            if (dnsServers.isNotBlank()) {
                dnsServers.split(' ', ',').forEach { server ->
                    if (server.isNotBlank()) builder.addDnsServer(server)
                }
            }
            if (Build.VERSION.SDK_INT >= 33) {
                copyPrefixes(options.getInet4RouteAddress()) { address, prefix -> builder.addRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
                copyPrefixes(options.getInet6RouteAddress()) { address, prefix -> builder.addRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
                copyPrefixes(options.getInet4RouteExcludeAddress()) { address, prefix -> builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
                copyPrefixes(options.getInet6RouteExcludeAddress()) { address, prefix -> builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
            } else {
                copyPrefixes(options.getInet4RouteRange()) { address, prefix -> builder.addRoute(address, prefix) }
                copyPrefixes(options.getInet6RouteRange()) { address, prefix -> builder.addRoute(address, prefix) }
            }
            copyStrings(options.getIncludePackage()) { packageName ->
                try {
                    builder.addAllowedApplication(packageName)
                } catch (error: PackageManager.NameNotFoundException) {
                    throw IllegalStateException("allowed package is not installed: $packageName", error)
                }
            }
            copyStrings(options.getExcludePackage()) { packageName ->
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (error: PackageManager.NameNotFoundException) {
                    throw IllegalStateException("disallowed package is not installed: $packageName", error)
                }
            }
        }
        val descriptor = builder.establish() ?: throw IllegalStateException("Android rejected VPN interface")
        tunnel = descriptor
        return descriptor.fd
    }

    private inline fun copyPrefixes(iterator: RoutePrefixIterator, block: (String, Int) -> Unit) {
        while (iterator.hasNext()) {
            val value = iterator.next() ?: continue
            block(value.address(), value.prefix())
        }
    }

    private inline fun copyStrings(iterator: StringIterator?, block: (String) -> Unit) {
        if (iterator == null) return
        while (iterator.hasNext()) iterator.next()?.let(block)
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun useProcFS(): Boolean = false
    override fun packageNameByUid(uid: Int): String =
        packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty()
    override fun uidByPackageName(packageName: String): Int =
        runCatching { packageManager.getPackageUid(packageName, 0) }.getOrDefault(Process.INVALID_UID)
    override fun autoDetectInterfaceControl(fd: Int) {
        if (!protect(fd)) throw IllegalStateException("Android refused to protect an upstream socket")
    }
    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun clearDNSCache() = Unit

    override fun findConnectionOwner(
        ipProtocol: Int, sourceAddress: String, sourcePort: Int,
        destinationAddress: String, destinationPort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < 29) return Process.INVALID_UID
        return connectivity?.getConnectionOwnerUid(
            ipProtocol, InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        ) ?: Process.INVALID_UID
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = updateInterface(listener, network)
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = updateInterface(listener, network)
            override fun onLost(network: Network) = updateInterface(listener, null)
        }
        defaultCallback = callback
        connectivity?.registerDefaultNetworkCallback(callback)
    }

    private fun updateInterface(listener: InterfaceUpdateListener, network: Network?) {
        val active = network ?: connectivity?.activeNetwork
        val properties = active?.let(connectivity!!::getLinkProperties)
        val name = properties?.interfaceName
        if (name == null) {
            listener.updateDefaultInterface("", -1, false, false)
            return
        }
        val index = try { Os.if_nametoindex(name) } catch (_: Exception) { 0 }
        listener.updateDefaultInterface(name, index, false, false)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        defaultCallback?.let { runCatching { connectivity?.unregisterNetworkCallback(it) } }
        defaultCallback = null
    }

    // Go's netip.ParsePrefix rejects IPv6 zone suffixes ("fe80::1%wlan0/64")
    // and panics the whole process when link-local addresses (which
    // carry a zone on Android) are passed through verbatim.
    private fun stripZone(address: InetAddress?): String =
        address?.hostAddress?.substringBefore('%').orEmpty()

    override fun getInterfaces(): NetworkInterfaceIterator {
        val result = mutableListOf<NetworkInterface>()
        val javaInterfaces = runCatching { JavaNetworkInterface.getNetworkInterfaces()?.toList().orEmpty() }.getOrDefault(emptyList())
        for (network in connectivity?.allNetworks.orEmpty()) {
            val properties = connectivity?.getLinkProperties(network) ?: continue
            val capabilities = connectivity?.getNetworkCapabilities(network) ?: continue
            val name = properties.interfaceName ?: continue
            val java = javaInterfaces.find { it.name == name }
            val item = NetworkInterface().apply {
                this.name = name
                index = java?.index ?: runCatching { Os.if_nametoindex(name) }.getOrDefault(0)
                mtu = java?.mtu ?: if (Build.VERSION.SDK_INT >= 29) properties.mtu.takeIf { it > 0 } ?: 1500 else 1500
                addresses = StringArray(java?.interfaceAddresses?.map { "${stripZone(it.address)}/${it.networkPrefixLength}" }?.iterator()
                    ?: properties.linkAddresses.map { "${stripZone(it.address)}/${it.prefixLength}" }.iterator())
                dnsServer = StringArray(properties.dnsServers.map { stripZone(it) }.filter { it.isNotEmpty() }.iterator())
                type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                flags = if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) OsConstants.IFF_UP or OsConstants.IFF_RUNNING else 0
                metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
            result.add(item)
        }
        return NetworkInterfaceArray(result.iterator())
    }

    override fun readWIFIState(): WIFIState {
        val wifi = applicationContext.getSystemService(WifiManager::class.java)
        val info = runCatching { wifi?.connectionInfo }.getOrNull()
        val ssid = info?.ssid?.trim('"').orEmpty()
        return WIFIState(
            if (ssid == "<unknown ssid>") "" else ssid,
            info?.bssid.orEmpty(),
        )
    }
    override fun sendNotification(notification: BoxNotification) {
        // Engine strings and type IDs are not a stable, localized connection
        // state contract. Do not forward them or turn an unknown notification
        // into a misleading "Protected" status.
    }
    override fun writeLog(message: String?) {
        Log.d(TAG, message.orEmpty())
    }

    override fun postServiceClose() {
        boxService = null
        closeTunnel()
    }

    override fun serviceReload() {
        val config = currentConfig() ?: return
        val service = Libbox.newService(withTun(config), this)
        runCatching { boxService?.close() }
        boxService = service
        commandServer?.setService(service)
        service.start()
    }

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
        available = false
        enabled = false
    }

    override fun setSystemProxyEnabled(enabled: Boolean) = Unit

    override fun onRevoke() {
        requestStop(this)
        super.onRevoke()
    }

    override fun onDestroy() {
        invalidateActive(IllegalStateException("Android VPN service was destroyed"))
        closeBox()
        connectivity = null
        if (instance === this) instance = null
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun closeBox() {
        runCatching { boxService?.close() }
        boxService = null
        runCatching { commandServer?.close() }
        commandServer = null
        closeTunnel()
    }

    private fun closeTunnel() {
        runCatching { tunnel?.close() }
        tunnel = null
    }

    private val resolver = object : LocalDNSTransport {
        override fun raw(): Boolean = false
        override fun exchange(ctx: ExchangeContext, message: ByteArray) {
            throw UnsupportedOperationException("raw DNS is unavailable")
        }

        override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
            val active = connectivity?.activeNetwork ?: throw IllegalStateException("missing default interface")
            if (Build.VERSION.SDK_INT < 29) {
                val answer = try {
                    active.getAllByName(domain)
                } catch (_: Exception) {
                    ctx.errorCode(3)
                    return
                }
                ctx.success(answer.map { stripZone(it) }.filter { it.isNotEmpty() }.joinToString("\n"))
                return
            }
            val latch = CountDownLatch(1)
            val signal = CancellationSignal()
            var completed = false
            val type = when {
                network.endsWith("4") -> DnsResolver.TYPE_A
                network.endsWith("6") -> DnsResolver.TYPE_AAAA
                else -> null
            }
            val callback = object : DnsResolver.Callback<Collection<InetAddress>> {
                override fun onAnswer(answer: Collection<InetAddress>, rcode: Int) {
                    if (rcode == 0) {
                        ctx.success(answer.map { stripZone(it) }.filter { it.isNotEmpty() }.joinToString("\n"))
                    } else {
                        ctx.errorCode(rcode)
                    }
                    completed = true
                    latch.countDown()
                }

                override fun onError(error: DnsResolver.DnsException) {
                    val cause = error.cause
                    if (cause is ErrnoException) ctx.errnoCode(cause.errno) else ctx.errorCode(2)
                    completed = true
                    latch.countDown()
                }
            }
            ctx.onCancel {
                signal.cancel()
                latch.countDown()
            }
            if (type == null) {
                DnsResolver.getInstance().query(active, domain, DnsResolver.FLAG_NO_RETRY, dnsExecutor, signal, callback)
            } else {
                DnsResolver.getInstance().query(active, domain, type, DnsResolver.FLAG_NO_RETRY, dnsExecutor, signal, callback)
            }
            if (!latch.await(15, TimeUnit.SECONDS)) throw IllegalStateException("DNS lookup timed out")
            if (!completed) throw IllegalStateException("DNS lookup was cancelled")
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL_ID, getString(R.string.vpn_channel_name), NotificationManager.IMPORTANCE_LOW))
    }

    private fun notification(status: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, DuneVpnService::class.java).setAction(ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE)
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID) else Notification.Builder(this)
        return builder.setContentTitle(getString(R.string.app_name)).setContentText(status)
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentIntent(open).setOngoing(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.vpn_disconnect), stop).build()).build()
    }

    private fun updateNotification(status: String) {
        runCatching {
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(status))
        }.onFailure { Log.w(TAG, "Unable to update VPN notification", it) }
    }

    companion object {
        private const val TAG = "DuneVpnService"
        private const val CHANNEL_ID = "vpn"
        private const val NOTIFICATION_ID = 41
        private const val EXTRA_REQUEST_ID = "request_id"
        private val ENV_NAME = Regex("[A-Za-z_][A-Za-z0-9_]*")
        private val dnsExecutor = Executors.newSingleThreadExecutor()
        private val lifecycleLock = Any()
        private val generation = AtomicLong(0)
        private var active: StartRequest? = null
        private var runningConfig: String? = null
        @Volatile private var instance: DuneVpnService? = null
        const val ACTION_DISCONNECT = "org.dune.client.DISCONNECT"
        var prepare: (() -> Unit)? = null

        @JvmStatic fun startRouter(config: String) = startRouterWithEnv(config, "")

        @JvmStatic fun startRouterWithEnv(config: String, environment: String) {
            prepareCoreAssets()
            val request = StartRequest(generation.incrementAndGet(), config, environment)
            synchronized(lifecycleLock) {
                active?.complete(IllegalStateException("VPN start was superseded"))
                active = request
                runningConfig = null
            }
            try {
                val activity = MainActivity.current ?: throw IllegalStateException("Dune activity is not ready")
                if (VpnService.prepare(activity) != null) {
                    prepare?.invoke() ?: throw IllegalStateException("VPN consent is required")
                } else {
                    startService(activity, request)
                }
            } catch (error: Throwable) {
                cancelRequest(request, error, true)
                throw IllegalStateException(error.message, error)
            }
            if (!request.latch.await(600, TimeUnit.SECONDS)) {
                val error = IllegalStateException("Android VPN start timed out")
                cancelRequest(request, error, true)
                throw error
            }
            request.error?.let { throw IllegalStateException(it.message, it) }
        }

        @JvmStatic @Synchronized fun prepareCoreAssets() {
            val context = applicationContext()
            val routerDir = File(context.filesDir, "router")
            if (!routerDir.isDirectory && !routerDir.mkdirs()) {
                throw IllegalStateException("unable to create the router asset directory")
            }
            for (name in listOf("geoip.dat", "geosite.dat")) {
                val destination = File(routerDir, name)
                val temporary = File(routerDir, "$name.tmp")
                try {
                    temporary.delete()
                    context.assets.open(name).use { input ->
                        temporary.outputStream().use { output ->
                            input.copyTo(output)
                            output.fd.sync()
                        }
                    }
                    if (temporary.length() == 0L) throw IllegalStateException("core asset is empty: $name")
                    Os.rename(temporary.absolutePath, destination.absolutePath)
                } catch (error: Throwable) {
                    throw IllegalStateException("required core asset is unavailable: $name", error)
                } finally {
                    temporary.delete()
                }
            }
            Os.setenv("XRAY_LOCATION_ASSET", routerDir.absolutePath, true)
            Os.setenv("SINGBOX_LOCATION_ASSET", routerDir.absolutePath, true)
        }

        private fun applicationContext(): Context {
            MainActivity.current?.applicationContext?.let { return it }
            instance?.applicationContext?.let { return it }
            val application = runCatching {
                Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication").invoke(null) as? Context
            }.getOrNull()
            return application ?: throw IllegalStateException("Android application context is not ready")
        }

        private fun startService(activity: MainActivity, request: StartRequest) {
            activity.runOnUiThread {
                if (!isActive(request)) return@runOnUiThread
                val intent = Intent(activity, DuneVpnService::class.java)
                    .putExtra(EXTRA_REQUEST_ID, request.id)
                ContextCompat.startForegroundService(activity, intent)
            }
        }

        @JvmStatic fun stopRouter() {
            invalidateActive(IllegalStateException("VPN start was cancelled"))
            stopService(true)
        }

        @JvmStatic fun onConsentResult(granted: Boolean) {
            val request = synchronized(lifecycleLock) { active }
            if (request == null) return
            if (!granted) {
                cancelRequest(request, SecurityException("VPN consent denied"), true)
                return
            }
            val activity = MainActivity.current
            if (activity == null) {
                cancelRequest(request, IllegalStateException("Android VPN request is no longer active"), true)
            } else {
                startService(activity, request)
            }
        }

        @JvmStatic fun requestStop(context: Context) {
            invalidateActive(IllegalStateException("VPN was disconnected by Android"))
            stopService(false)
            runCatching { nativeExternalStop() }
        }

        @JvmStatic fun isRouterRunning(): Boolean {
            val service = instance ?: return false
            return service.commandServer != null && service.tunnel != null
        }

        @JvmStatic fun nativeBinaryPath(name: String): String {
            require(name.isNotBlank() && !name.contains('/')) { "invalid native library name" }
            return File(applicationContext().applicationInfo.nativeLibraryDir, name).absolutePath
        }

        @JvmStatic fun protectFd(fd: Int): Boolean {
            if (fd < 0 || Build.VERSION.SDK_INT < 29) return false
            val service = instance ?: return false
            return runCatching { service.protect(fd) }.getOrDefault(false)
        }

        @JvmStatic private external fun nativeExternalStop()

        private fun activeRequest(requestId: Long): StartRequest? = synchronized(lifecycleLock) {
            active?.takeIf { VpnGeneration.matches(it.id, generation.get(), requestId) }
        }

        private fun currentConfig(): String? = synchronized(lifecycleLock) { runningConfig }

        private fun isActive(request: StartRequest): Boolean = synchronized(lifecycleLock) {
            active === request && VpnGeneration.matches(active?.id, generation.get(), request.id)
        }

        private fun ensureActive(request: StartRequest) {
            if (!isActive(request)) throw IllegalStateException("VPN start was cancelled")
        }

        private fun completeStart(request: StartRequest, error: Throwable?) {
            val ownsRequest = synchronized(lifecycleLock) {
                if (active !== request || generation.get() != request.id) {
                    false
                } else {
                    active = null
                    runningConfig = if (error == null) request.config else null
                    true
                }
            }
            if (ownsRequest) request.complete(error)
        }

        private fun cancelRequest(request: StartRequest, error: Throwable, stop: Boolean) {
            val ownsRequest = synchronized(lifecycleLock) {
                if (generation.get() != request.id) {
                    false
                } else {
                    generation.incrementAndGet()
                    active = null
                    runningConfig = null
                    true
                }
            }
            request.complete(error)
            if (ownsRequest && stop) stopService(true)
        }

        private fun invalidateActive(error: Throwable) {
            val request = synchronized(lifecycleLock) {
                generation.incrementAndGet()
                runningConfig = null
                active.also { active = null }
            }
            request?.complete(error)
        }

        private fun stopService(wait: Boolean) {
            val service = instance ?: return
            val stopped = CountDownLatch(1)
            try {
                service.worker.execute {
                    try {
                        service.closeBox()
                        service.stopForeground(STOP_FOREGROUND_REMOVE)
                        service.stopSelf()
                    } finally {
                        stopped.countDown()
                    }
                }
            } catch (_: java.util.concurrent.RejectedExecutionException) {
                service.closeBox()
                stopped.countDown()
            }
            if (wait && !stopped.await(60, TimeUnit.SECONDS)) {
                throw IllegalStateException("Android VPN stop timed out")
            }
        }
    }
}

private class StartRequest(val id: Long, val config: String, val environment: String) {
    val latch = CountDownLatch(1)
    @Volatile var error: Throwable? = null

    fun complete(failure: Throwable?) {
        error = failure
        latch.countDown()
    }
}

private class StringArray(private val values: Iterator<String>) : StringIterator {
    private val items = values.asSequence().toList()
    private val iterator = items.iterator()
    override fun hasNext(): Boolean = iterator.hasNext()
    override fun len(): Int = items.size
    override fun next(): String = iterator.next()
}

private class NetworkInterfaceArray(private val values: Iterator<NetworkInterface>) : NetworkInterfaceIterator {
    override fun hasNext(): Boolean = values.hasNext()
    override fun next(): NetworkInterface = values.next()
}
