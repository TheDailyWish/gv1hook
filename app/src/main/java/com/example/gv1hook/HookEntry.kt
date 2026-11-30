package com.example.gv1hook

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import android.util.Log
import dalvik.system.BaseDexClassLoader
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.lang.reflect.Modifier
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Collections
import java.util.WeakHashMap

class HookEntry : IXposedHookLoadPackage {

    companion object {
        private const val TARGET_PKG = "dev.jing.glovohook"
        private const val TAG = "[GV1Hook]"

        private val hookedLoaders: MutableSet<ClassLoader> =
            Collections.newSetFromMap(WeakHashMap())

        private val NATIVE_CANDIDATES = listOf(
            "dev.jing.dispatchkit.util.Native",
            "Native"
        )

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

        log("Hooking $TARGET_PKG (process=${lpparam.processName})")

        lpparam.classLoader?.let { inspectChain(it, "lpparam.classLoader") }
        Thread.currentThread().contextClassLoader?.let { inspectChain(it, "Thread.contextClassLoader") }

        runCatching {
            XposedBridge.hookAllConstructors(
                BaseDexClassLoader::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val created = param.thisObject as? ClassLoader ?: return
                            inspectChain(created, "new BaseDexClassLoader")
                        }
                    }
                }
            )
        }.onFailure { log("BaseDexClassLoader ctor hook err: $it") }

        runCatching {
            XposedHelpers.findAndHookMethod(
                Application::class.java,
                "attach",
                Context::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val ctx = param.args.firstOrNull() as? Context ?: return
                            log("Application.attach fired for ctx=${ctx.javaClass.name} pkg=${ctx.packageName}")
                            ensureTokenInPrefs(ctx)
                            ctx.classLoader?.let { inspectChain(it, "Application.attach.classLoader") }
                            Thread.currentThread().contextClassLoader?.let {
                                inspectChain(it, "Application.attach.threadCL")
                            }
                        }
                    }
                }
            )
        }.onFailure { log("Application.attach hook err: $it") }
    }

    private fun inspectChain(startCl: ClassLoader, source: String) {
        var cur: ClassLoader? = startCl
        var depth = 0
        while (cur != null && depth < 6) {
            tryHookClassLoader(cur, "$source[depth=$depth]")
            cur = cur.parent
            depth++
        }
    }

    private fun safeFindClass(name: String, cl: ClassLoader): Class<*>? {
        val viaXposed = XposedHelpers.findClassIfExists(name, cl)
        if (viaXposed != null) return viaXposed
        return runCatching { Class.forName(name, false, cl) }.getOrNull()
    }

    private fun tryHookClassLoader(cl: ClassLoader, source: String) {
        synchronized(hookedLoaders) {
            if (!hookedLoaders.add(cl)) return
        }
        log("Inspecting ClassLoader ($source): ${cl.javaClass.name} @${System.identityHashCode(cl)}")

        runCatching { hookNativeMethods(cl) }.onFailure { log("hookNativeMethods err: $it") }
        runCatching { hookLicenseCheckers(cl) }.onFailure { log("hookLicenseCheckers err: $it") }
        runCatching { hookPrefsAndBoundId(cl) }.onFailure { log("hookPrefsAndBoundId err: $it") }
        runCatching { inspectAndHookXa3(cl) }.onFailure { log("inspectAndHookXa3 err: $it") }
    }

    private fun findNativeClass(cl: ClassLoader): Class<*>? {
        for (name in NATIVE_CANDIDATES) {
            val found = safeFindClass(name, cl)
            if (found != null) {
                log("Resolved Native class as '${found.name}'")
                return found
            }
        }
        return null
    }

    private fun hookNativeMethods(cl: ClassLoader) {
        val nativeCls = findNativeClass(cl)
        if (nativeCls == null) {
            log("Native class not found in ${cl.javaClass.name} @${System.identityHashCode(cl)}")
            return
        }

        XposedBridge.hookAllMethods(nativeCls, "c", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    val argsDesc = param.args?.joinToString { shorten(it?.toString() ?: "null") } ?: ""
                    val orig = param.result
                    if (param.args.size == 4 && param.result is Int) {
                        param.result = 0
                    }
                    log("Native.c args=[$argsDesc] orig=$orig -> res=${param.result}")
                }
            }
        })
        log("Hooked ${nativeCls.name}.c")
    }

    private fun hookLicenseCheckers(cl: ClassLoader) {
        val qiCls = safeFindClass("QI", cl)
        if (qiCls == null) {
            log("QI class not found in ${cl.javaClass.name} @${System.identityHashCode(cl)}")
            return
        }

        XposedBridge.hookAllMethods(qiCls, "D3", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    val a1 = if (param.args.size >= 2) param.args[1]?.toString() else null
                    if (param.args.size >= 2 && param.args[1] is String) {
                        val cur = param.args[1] as String
                        if (cur.isBlank() || !cur.startsWith("GV1.")) {
                            param.args[1] = PERPETUAL_TOKEN
                        }
                    }
                    log("QI.D3 before arg0=${shorten(param.args.getOrNull(0)?.toString() ?: "null")} arg1=${shorten(a1 ?: "null")} -> ${shorten(param.args.getOrNull(1)?.toString() ?: "null")}")
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    val orig = param.result
                    if (param.result is Int) {
                        param.result = 0
                    }
                    log("QI.D3 after orig=$orig -> res=${param.result}")
                }
            }
        })

        XposedBridge.hookAllMethods(qiCls, "H2", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    val ctx = param.args.firstOrNull() as? Context
                    if (ctx != null) {
                        ensureTokenInPrefs(ctx)
                    }
                    log("QI.H2 before ctx=${ctx?.packageName ?: param.args.firstOrNull()?.javaClass?.name}")
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    val orig = param.result
                    if (param.result is Boolean) {
                        param.result = true
                    }
                    log("QI.H2 after orig=$orig -> res=${param.result}")
                }
            }
        })
        log("Hooked QI.D3 and QI.H2")
    }

    private fun hookPrefsAndBoundId(cl: ClassLoader) {
        val spImplCls = safeFindClass("android.app.SharedPreferencesImpl", cl) ?: return

        XposedHelpers.findAndHookMethod(
            spImplCls,
            "getString",
            String::class.java,
            String::class.java,
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    runCatching {
                        val key = param.args.firstOrNull() as? String ?: return
                        if (key == "license_token" || key == "license_bound_id" || key.contains("license", ignoreCase = true)) {
                            val current = param.result as? String
                            if (key == "license_token" && (current.isNullOrBlank() || !current.startsWith("GV1."))) {
                                param.result = PERPETUAL_TOKEN
                            }
                            log("SP.getString key=$key orig=${shorten(current ?: "null")} -> res=${shorten(param.result?.toString() ?: "null")}")
                        }
                    }
                }
            }
        )
    }

    private fun inspectAndHookXa3(cl: ClassLoader) {
        val xa3Cls = safeFindClass("Xa3", cl) ?: return
        val methodsK = xa3Cls.declaredMethods.filter { it.name == "K" }
        if (methodsK.isEmpty()) return

        val fieldsJM = xa3Cls.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && (it.name == "J" || it.name == "M") }
            .joinToString {
                val v = runCatching {
                    it.isAccessible = true
                    it.get(null)?.toString() ?: "null"
                }.getOrElse { "err" }
                "${it.name}=${shorten(v)}"
            }
        log("Xa3 found: K_count=${methodsK.size}, static_JM=[$fieldsJM]")

        val nativeCls = findNativeClass(cl)
        XposedBridge.hookAllMethods(xa3Cls, "K", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    val prefs = param.args.firstOrNull() as? SharedPreferences ?: return
                    val nativeInstance = nativeCls?.let {
                        runCatching { XposedHelpers.getStaticObjectField(it, "c") }.getOrNull()
                    }
                    val devId = if (nativeInstance != null) {
                        runCatching {
                            XposedHelpers.callMethod(nativeInstance, "o", "") as? String
                        }.getOrNull()
                    } else {
                        null
                    }

                    if (!devId.isNullOrEmpty()) {
                        runCatching {
                            XposedHelpers.setStaticObjectField(xa3Cls, "J", devId)
                            prefs.edit().putString("license_bound_id", devId).apply()
                        }
                    }
                    val curToken = prefs.getString("license_token", null)
                    if (curToken.isNullOrBlank() || !curToken.startsWith("GV1.")) {
                        runCatching {
                            XposedHelpers.setStaticObjectField(xa3Cls, "M", PERPETUAL_TOKEN)
                            prefs.edit().putString("license_token", PERPETUAL_TOKEN).apply()
                        }
                    }
                    log("Xa3.K after devId=${shorten(devId ?: "null")} token=${shorten(prefs.getString("license_token", "null") ?: "null")}")
                }
            }
        })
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

    private fun shorten(value: String): String {
        return if (value.length > 40) value.take(37) + "..." else value
    }

    private fun log(msg: String) {
        runCatching { XposedBridge.log("$TAG $msg") }
            .onFailure { Log.i(TAG, msg) }
    }
}
