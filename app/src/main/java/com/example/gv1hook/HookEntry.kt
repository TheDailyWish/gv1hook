package com.example.gv1hook

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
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
        log("Hooking $TARGET_PKG")

        hookNativeMethods(cl)
        hookLicenseCheckers(cl)
        hookPrefsAndBoundId(cl)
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
                    log("Native.c intercepted (was=${param.result}), forcing 0")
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
                if (param.args.size >= 2 && param.args[1] is String) {
                    val cur = param.args[1] as String
                    if (!cur.startsWith("GV1.")) {
                        param.args[1] = PERPETUAL_TOKEN
                    }
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                if (param.args.size == 3 && param.result is Int) {
                    log("QI.D3 intercepted (was=${param.result}), forcing 0")
                    param.result = 0
                }
            }
        })

        XposedBridge.hookAllMethods(qiCls, "H2", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                if (param.args.isNotEmpty() && param.args[0] is Context) {
                    val ctx = param.args[0] as Context
                    ensureTokenInPrefs(ctx)
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                if (param.args.size == 2 && param.result is Boolean) {
                    log("QI.H2 intercepted (was=${param.result}), forcing true")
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
                    }
                }
            }
        )

        val xa3Cls = XposedHelpers.findClassIfExists("Xa3", cl)
        val nativeCls = XposedHelpers.findClassIfExists("dev.jing.dispatchkit.util.Native", cl)
        if (xa3Cls != null && nativeCls != null) {
            XposedBridge.hookAllMethods(xa3Cls, "K", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val prefs = param.args.firstOrNull() as? SharedPreferences ?: return
                    val devId = runCatching {
                        XposedHelpers.callStaticMethod(nativeCls, "o") as? String
                    }.getOrNull()

                    if (!devId.isNullOrEmpty()) {
                        runCatching {
                            XposedHelpers.setStaticObjectField(xa3Cls, "J", devId)
                            prefs.edit().putString("license_bound_id", devId).apply()
                        }
                    }
                    if (prefs.getString("license_token", null).isNullOrEmpty()) {
                        runCatching {
                            XposedHelpers.setStaticObjectField(xa3Cls, "M", PERPETUAL_TOKEN)
                            prefs.edit().putString("license_token", PERPETUAL_TOKEN).apply()
                        }
                    }
                    log("Xa3.K synced (devId=${devId != null})")
                }
            })
        }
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
