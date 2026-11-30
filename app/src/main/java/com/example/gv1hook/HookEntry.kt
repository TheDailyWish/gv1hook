package com.example.gv1hook

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.lang.reflect.Modifier
import java.nio.ByteBuffer
import java.nio.ByteOrder

class HookEntry : IXposedHookLoadPackage {

    companion object {
        private const val TARGET_PKG = "dev.jing.glovohook"
        private const val TAG = "[GV1Hook]"

        private val PERPETUAL_TOKEN: String by lazy {
            val buf = ByteBuffer.allocate(19).order(ByteOrder.BIG_ENDIAN)
            buf.put(0, 0x01.toByte())
            buf.put(1, 0x01.toByte())
            buf.put(2, 0x00.toByte())
            buf.putShort(11, 1827.toShort())
            buf.putShort(13, 0.toShort())
            buf.putInt(15, 1000001)
            val b64 = Base64.encodeToString(
                buf.array(),
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            )
            "GV1.$b64.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }
    }

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != TARGET_PKG) return

        val cl = lpparam.classLoader
        log("Hooking $TARGET_PKG (diag mode)")

        hookNativeMethods(cl)
        hookLicenseCheckers(cl)
        hookPrefsAndBoundId(cl)
        inspectAndHookXa3(cl)
    }

    private fun hookNativeMethods(cl: ClassLoader) {
        val nativeCls = XposedHelpers.findClassIfExists("dev.jing.dispatchkit.util.Native", cl)
        if (nativeCls == null) {
            log("Native class not found")
            return
        }
        log("Native class found, hooking 'c'")

        XposedBridge.hookAllMethods(nativeCls, "c", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                if (param.args.size == 4 && param.result is Int) {
                    log("Native.c(a0=${param.args[0]}, a1=${param.args[1]}, a2=${param.args[2]}, a3=${param.args[3]}) -> was=${param.result}, forcing 0")
                    param.result = 0
                }
            }
        })
    }

    private fun hookLicenseCheckers(cl: ClassLoader) {
        val qiCls = XposedHelpers.findClassIfExists("QI", cl)
        if (qiCls == null) {
            log("QI class not found")
            return
        }
        log("QI class found, hooking D3 & H2")

        XposedBridge.hookAllMethods(qiCls, "D3", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                val arg1 = if (param.args.size > 1) param.args[1] else null
                log("QI.D3 before: argc=${param.args.size}, arg1=$arg1")
                if (param.args.size >= 2 && param.args[1] is String) {
                    val cur = param.args[1] as String
                    if (!cur.startsWith("GV1.")) {
                        param.args[1] = PERPETUAL_TOKEN
                        log("QI.D3 replaced arg1 with perpetual token")
                    }
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                if (param.result is Int) {
                    log("QI.D3 after: was=${param.result}, forcing 0")
                    param.result = 0
                }
            }
        })

        XposedBridge.hookAllMethods(qiCls, "H2", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                log("QI.H2 before: argc=${param.args.size}, arg0=${param.args.firstOrNull()?.javaClass?.name}")
                if (param.args.isNotEmpty() && param.args[0] is Context) {
                    val ctx = param.args[0] as Context
                    ensureTokenInPrefs(ctx)
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                if (param.result is Boolean) {
                    log("QI.H2 after: was=${param.result}, forcing true")
                    param.result = true
                }
            }
        })
    }

    private fun hookPrefsAndBoundId(cl: ClassLoader) {
        XposedHelpers.findAndHookMethod(
            "android.app.SharedPreferencesImpl",
            cl,
            "getString",
            String::class.java,
            String::class.java,
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val key = param.args[0] as? String ?: return
                    if (key == "license_token") {
                        val current = param.result as? String
                        if (current.isNullOrBlank() || !current.startsWith("GV1.")) {
                            log("Prefs getString(license_token) replaced with perpetual token")
                            param.result = PERPETUAL_TOKEN
                        }
                    } else if (shouldLogPrefKey(key)) {
                        log("Prefs getString(key='$key') -> ${shorten(param.result)}")
                    }
                }
            }
        )

        XposedHelpers.findAndHookMethod(
            "android.app.SharedPreferencesImpl",
            cl,
            "getBoolean",
            String::class.java,
            Boolean::class.javaPrimitiveType,
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val key = param.args[0] as? String ?: return
                    if (shouldLogPrefKey(key)) {
                        log("Prefs getBoolean(key='$key', def=${param.args[1]}) -> ${param.result}")
                    }
                }
            }
        )

        XposedHelpers.findAndHookMethod(
            "android.app.SharedPreferencesImpl",
            cl,
            "getInt",
            String::class.java,
            Int::class.javaPrimitiveType,
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val key = param.args[0] as? String ?: return
                    if (shouldLogPrefKey(key)) {
                        log("Prefs getInt(key='$key', def=${param.args[1]}) -> ${param.result}")
                    }
                }
            }
        )
    }

    private fun inspectAndHookXa3(cl: ClassLoader) {
        val xa3Cls = XposedHelpers.findClassIfExists("Xa3", cl)
        if (xa3Cls == null) {
            log("Xa3 class NOT found in classLoader")
            return
        }

        val methodsK = xa3Cls.declaredMethods.filter { it.name == "K" }
        val fieldsJM = xa3Cls.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && (it.name == "J" || it.name == "M") }
            .joinToString { "${it.name}:${it.type.simpleName}=${runCatching { it.apply { isAccessible = true }.get(null) }.getOrElse { "err" }}" }

        log("Xa3 found: K_count=${methodsK.size}, static_JM=[$fieldsJM]")

        if (methodsK.isEmpty()) return

        val nativeCls = XposedHelpers.findClassIfExists("dev.jing.dispatchkit.util.Native", cl)
        XposedBridge.hookAllMethods(xa3Cls, "K", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                val prefs = param.args.firstOrNull() as? SharedPreferences
                val devId = if (nativeCls != null) {
                    runCatching {
                        XposedHelpers.callStaticMethod(nativeCls, "o") as? String
                    }.getOrNull()
                } else {
                    null
                }

                if (prefs != null && !devId.isNullOrEmpty()) {
                    runCatching {
                        XposedHelpers.setStaticObjectField(xa3Cls, "J", devId)
                        prefs.edit().putString("license_bound_id", devId).apply()
                    }
                }
                if (prefs != null && prefs.getString("license_token", null).isNullOrEmpty()) {
                    runCatching {
                        XposedHelpers.setStaticObjectField(xa3Cls, "M", PERPETUAL_TOKEN)
                        prefs.edit().putString("license_token", PERPETUAL_TOKEN).apply()
                    }
                }
                log("Xa3.K after: argc=${param.args.size}, hasPrefs=${prefs != null}, devIdPresent=${!devId.isNullOrEmpty()}")
            }
        })
    }

    private fun shouldLogPrefKey(key: String): Boolean {
        val k = key.lowercase()
        return k.contains("incognia") ||
            k.contains("license") ||
            k.contains("bound") ||
            k.contains("token") ||
            k.contains("bypass") ||
            k.contains("glovo") ||
            k.contains("auth") ||
            k.contains("status")
    }

    private fun shorten(value: Any?): String {
        val s = value?.toString() ?: "null"
        return if (s.length > 48) s.take(45) + "..." else s
    }

    private fun ensureTokenInPrefs(context: Context) {
        runCatching {
            val prefs = context.getSharedPreferences("${context.packageName}_preferences", Context.MODE_PRIVATE)
            val existing = prefs.getString("license_token", null)
            if (existing.isNullOrBlank() || !existing.startsWith("GV1.")) {
                prefs.edit().putString("license_token", PERPETUAL_TOKEN).apply()
            }
        }
    }

    private fun log(msg: String) {
        XposedBridge.log("$TAG $msg")
    }
}
