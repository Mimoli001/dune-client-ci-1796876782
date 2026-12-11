-keep class io.nekohasekai.libbox.** { *; }
-keep class dev.slint.** { *; }
-keepclassmembers class org.dune.client.** { native <methods>; }
# These entry points are called by name from Rust through JNI.
-keepclassmembers class org.dune.client.vpn.DuneVpnService {
    public static void startRouter(java.lang.String);
    public static void startRouterWithEnv(java.lang.String,java.lang.String);
    public static void stopRouter();
    public static void prepareCoreAssets();
    public static boolean isRouterRunning();
    public static java.lang.String nativeBinaryPath(java.lang.String);
    public static void onConsentResult(boolean);
    public static void requestStop(android.content.Context);
    public static boolean protectFd(int);
}
# Called by name from Rust (android_ui_preferences) through JNI.
-keepclassmembers class org.dune.client.MainActivity {
    public boolean isSystemDarkMode();
    public boolean isReduceMotionEnabled();
    public int systemNavInsetBottomDp();
    public int systemNavInsetTopDp();
}
-dontwarn org.slf4j.**
