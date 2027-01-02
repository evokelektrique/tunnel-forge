# JNI: RegisterNatives binds VpnBridge explicitly; native helpers still resolve these Kotlin peers.
-keep class io.github.evokelektrique.tunnelforge.TunnelVpnService {
    public static boolean protectSocketFd(int);
}
-keep class io.github.evokelektrique.tunnelforge.ProxyTunnelService {
    public static boolean bindSocketToPhysicalNetwork(int);
}
-keep class io.github.evokelektrique.tunnelforge.VpnBridge { *; }
-keep class io.github.evokelektrique.tunnelforge.NativeTunnelConfig { *; }
-keep class io.github.evokelektrique.tunnelforge.NativeNegotiatedTunnel { *; }
-keep class io.github.evokelektrique.tunnelforge.VpnTunnelEvents {
    public static void emitEngineLogFromNative(int, java.lang.String, java.lang.String);
}
-keep class io.github.evokelektrique.tunnelforge.SubscriptionAutoUpdateWorker { *; }

# Room 2.6.1 (used by WorkManager) only keeps RoomDatabase subclass names,
# so R8 full mode strips WorkDatabase_Impl.<init>() and its DAOs unless kept.
-keep class * extends androidx.room.RoomDatabase {
    <init>();
}
