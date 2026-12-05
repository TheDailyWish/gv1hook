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
import java.lang.reflect.Proxy
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Collections
import java.util.WeakHashMap

// Объединённый Клинок: Обход лицензии + подмена ответа Incognia для dev.jing.glovohook
class HookEntry : IXposedHookLoadPackage {

    companion object {
        private const val TARGET_PKG = "dev.jing.glovohook"
        private const val TAG = "[GV1Hook]"
        private const val ENABLE_VERBOSE_LOG = true

        private const val KEY_TOKEN = "license_token"
        private const val KEY_BOUND_ID = "license_bound_id"

        // Подменяемый токен для Incognia (при необходимости замени на целевое значение)
        private const val INCOGNIA_REPLACEMENT_TOKEN = "CANARY-SUBSTITUTED-TOKEN-0xDEADBEEF"
        private const val FORCE_SUCCESS_STATUS = true

        private val hookedLoaders: MutableSet<ClassLoader> =
            Collections.newSetFromMap(WeakHashMap())

        private val hookedIncogniaLoaders: MutableSet<ClassLoader> =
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

        log("Захват ${lpparam.packageName} (process=${lpparam.processName})")

        lpparam.classLoader?.let { inspectChain(it, "lpparam.classLoader") }
        Thread.currentThread().contextClassLoader?.let { inspectChain(it, "Thread.contextClassLoader") }

        // Перехватываем новые загрузчики (мультидекс / динамическая загрузка)
        runCatching {
            XposedBridge.hookAllConstructors(
                BaseDexClassLoader::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val created = param.thisObject as? ClassLoader ?: return
                            inspectChain(created, "BaseDexClassLoader.<init>")
                        }
                    }
                }
            )
        }.onFailure { log("BaseDexClassLoader hook err: $it") }

        runCatching {
            XposedHelpers.findAndHookMethod(
                Application::class.java,
                "attach",
                Context::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val ctx = param.args.firstOrNull() as? Context ?: return
                            ensureLicensePrefs(ctx, boundId = null)
                            ctx.classLoader?.let { inspectChain(it, "Application.attach.cl") }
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
        while (cur != null && depth < 8) {
            tryHookClassLoader(cur, "$source#$depth")
            cur = cur.parent
            depth++
        }
    }

    private fun safeFindClass(name: String, cl: ClassLoader): Class<*>? {
        return XposedHelpers.findClassIfExists(name, cl)
            ?: runCatching { Class.forName(name, false, cl) }.getOrNull()
    }

    private fun tryHookClassLoader(cl: ClassLoader, source: String) {
        synchronized(hookedLoaders) {
            if (!hookedLoaders.add(cl)) return
        }
        log("Осмотр ClassLoader ($source): ${cl.javaClass.name}")

        runCatching { hookNativeGuard(cl) }.onFailure { log("hookNativeGuard err: $it") }
        runCatching { hookQiCheckers(cl) }.onFailure { log("hookQiCheckers err: $it") }
        runCatching { hookPrefsLicenseReads(cl) }.onFailure { log("hookPrefsLicenseReads err: $it") }
        runCatching { hookXa3State(cl) }.onFailure { log("hookXa3State err: $it") }
        runCatching { installIncogniaSwap(cl) }.onFailure { log("installIncogniaSwap err: $it") }
    }

    // --- Блок 1: Снятие лицензии (из рабочего этапа) ---

    private fun findNativeClass(cl: ClassLoader): Class<*>? {
        for (name in NATIVE_CANDIDATES) {
            val found = safeFindClass(name, cl)
            if (found != null) return found
        }
        return null
    }

    private fun hookNativeGuard(cl: ClassLoader) {
        val nativeCls = findNativeClass(cl) ?: return
        XposedBridge.hookAllMethods(nativeCls, "c", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.args.size == 4 && param.result is Int) {
                        param.result = 0
                    }
                }
            }
        })
    }

    private fun hookQiCheckers(cl: ClassLoader) {
        val qiCls = safeFindClass("QI", cl) ?: return

        XposedBridge.hookAllMethods(qiCls, "D3", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.args.size >= 2 && param.args[1] is String) {
                        val cur = param.args[1] as String
                        if (cur.isBlank() || !cur.startsWith("GV1.")) {
                            param.args[1] = PERPETUAL_TOKEN
                        }
                    }
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.result is Int) {
                        param.result = 0
                    }
                }
            }
        })

        XposedBridge.hookAllMethods(qiCls, "H2", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    val ctx = param.args.firstOrNull() as? Context
                    if (ctx != null) ensureLicensePrefs(ctx, boundId = null)
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.result is Boolean) {
                        param.result = true
                    }
                }
            }
        })
    }

    private fun hookPrefsLicenseReads(cl: ClassLoader) {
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
                        if (key == KEY_TOKEN) {
                            val current = param.result as? String
                            if (current.isNullOrBlank() || !current.startsWith("GV1.")) {
                                param.result = PERPETUAL_TOKEN
                            }
                        } else if (key == KEY_BOUND_ID) {
                            val current = param.result as? String
                            if (current.isNullOrBlank()) {
                                val fallback = param.args.getOrNull(1) as? String
                                if (!fallback.isNullOrBlank()) param.result = fallback
                            }
                        }
                    }
                }
            }
        )
    }

    private fun hookXa3State(cl: ClassLoader) {
        val xa3Cls = safeFindClass("Xa3", cl) ?: return
        if (xa3Cls.declaredMethods.none { it.name == "K" }) return
        val nativeCls = findNativeClass(cl)

        XposedBridge.hookAllMethods(xa3Cls, "K", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    val prefs = param.args.firstOrNull() as? SharedPreferences
                    val nativeInstance = nativeCls?.let {
                        runCatching { XposedHelpers.getStaticObjectField(it, "c") }.getOrNull()
                    }
                    val devId = nativeInstance?.let { inst ->
                        runCatching { XposedHelpers.callMethod(inst, "o", "") as? String }.getOrNull()
                    }
                    if (!devId.isNullOrEmpty()) {
                        setStaticIfExists(xa3Cls, "J", devId)
                        prefs?.edit()?.putString(KEY_BOUND_ID, devId)?.apply()
                    }
                    val existingToken = prefs?.getString(KEY_TOKEN, null)
                    val finalToken = if (existingToken.isNullOrBlank() || !existingToken.startsWith("GV1.")) {
                        PERPETUAL_TOKEN
                    } else {
                        existingToken
                    }
                    setStaticIfExists(xa3Cls, "M", finalToken)
                    prefs?.edit()?.putString(KEY_TOKEN, finalToken)?.apply()
                }
            }
        })
    }

    private fun setStaticIfExists(cls: Class<*>, fieldName: String, value: Any?) {
        val field = cls.declaredFields.firstOrNull {
            it.name == fieldName && Modifier.isStatic(it.modifiers)
        } ?: return
        runCatching {
            field.isAccessible = true
            field.set(null, value)
        }
    }

    private fun ensureLicensePrefs(context: Context, boundId: String?) {
        runCatching {
            val prefs = context.getSharedPreferences(
                "${context.packageName}_preferences",
                Context.MODE_PRIVATE
            )
            val editor = prefs.edit()
            var changed = false
            val existingToken = prefs.getString(KEY_TOKEN, null)
            if (existingToken.isNullOrBlank() || !existingToken.startsWith("GV1.")) {
                editor.putString(KEY_TOKEN, PERPETUAL_TOKEN)
                changed = true
            }
            if (!boundId.isNullOrEmpty()) {
                val existingBound = prefs.getString(KEY_BOUND_ID, null)
                if (existingBound.isNullOrBlank()) {
                    editor.putString(KEY_BOUND_ID, boundId)
                    changed = true
                }
            }
            if (changed) editor.apply()
        }
    }

    // --- Блок 2: Подмена ответа Incognia (механика из incognia-poc) ---

    private fun installIncogniaSwap(cl: ClassLoader) {
        val incogniaCls = safeFindClass("com.incognia.Incognia", cl) ?: return
        val callbackCls = safeFindClass("com.incognia.Callback", cl) ?: return

        synchronized(hookedIncogniaLoaders) {
            if (!hookedIncogniaLoaders.add(cl)) return
        }
        log("Найден com.incognia.Incognia в загрузчике ${cl.javaClass.name} — ставим перехват коллбэков")

        val withStatusCls = safeFindClass("com.incognia.RequestTokenWithStatus", cl)
        val statusEnumCls = safeFindClass("com.incognia.RequestTokenStatus", cl)
        val successEnum = statusEnumCls?.enumConstants?.firstOrNull {
            it.toString() == "SUCCESS"
        }

        fun buildSwappedWithStatus(value: Any): Any {
            val origToken = runCatching {
                XposedHelpers.getObjectField(value, "token") as? String
                    ?: XposedHelpers.callMethod(value, "getToken") as? String
            }.getOrNull()

            val origStatus = runCatching {
                XposedHelpers.getObjectField(value, "status")
                    ?: XposedHelpers.callMethod(value, "getStatus")
            }.getOrNull()

            val targetStatus = if (FORCE_SUCCESS_STATUS && successEnum != null) {
                successEnum
            } else {
                origStatus
            }

            log("Incognia BEFORE swap: token=${shorten(origToken ?: "null")} status=$origStatus")

            val swapped = runCatching {
                val ctor = value.javaClass.getDeclaredConstructor(String::class.java, statusEnumCls)
                ctor.isAccessible = true
                ctor.newInstance(INCOGNIA_REPLACEMENT_TOKEN, targetStatus)
            }.recoverCatching {
                // Запасной вариант: создаём пустой экземпляр и проставляем поля напрямую
                val inst = XposedHelpers.newInstance(value.javaClass)
                runCatching { XposedHelpers.setObjectField(inst, "token", INCOGNIA_REPLACEMENT_TOKEN) }
                if (targetStatus != null) {
                    runCatching { XposedHelpers.setObjectField(inst, "status", targetStatus) }
                }
                inst
            }.getOrElse { err ->
                log("Incognia swap не удался: $err")
                value
            }

            log("Incognia AFTER swap: token=${shorten(INCOGNIA_REPLACEMENT_TOKEN)} status=$targetStatus")
            return swapped
        }

        fun wrapCallback(original: Any?, tag: String): Any? {
            if (original == null) return null
            return Proxy.newProxyInstance(cl, arrayOf(callbackCls)) { self, method, args ->
                when (method.name) {
                    "onCompleted" -> {
                        val value = args?.getOrNull(0)
                        val payload = if (value != null && withStatusCls != null && withStatusCls.isInstance(value)) {
                            buildSwappedWithStatus(value)
                        } else {
                            log("$tag onCompleted (raw): value=${shorten(value?.toString() ?: "null")} -> подмена")
                            INCOGNIA_REPLACEMENT_TOKEN
                        }
                        XposedHelpers.callMethod(original, "onCompleted", payload)
                        null
                    }
                    "equals" -> (args?.getOrNull(0) === self)
                    "hashCode" -> System.identityHashCode(self)
                    "toString" -> "GV1IncogniaSwapCallback($tag)"
                    else -> null
                }
            }
        }

        // Вариант 1: generateRequestToken(Long, Callback) и все перегрузки generateRequestToken
        runCatching {
            XposedBridge.hookAllMethods(incogniaCls, "generateRequestToken", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val cbIdx = param.args.indexOfFirst { it != null && callbackCls.isInstance(it) }
                    if (cbIdx >= 0) {
                        log("Incognia.generateRequestToken перехвачен (arg[$cbIdx])")
                        param.args[cbIdx] = wrapCallback(param.args[cbIdx], "generateRequestToken")
                    }
                }
            })
        }.onFailure { log("hook generateRequestToken err: $it") }

        // Вариант 2: generateRequestTokenWithStatus(RequestTokenOptions, Callback) и перегрузки
        runCatching {
            XposedBridge.hookAllMethods(incogniaCls, "generateRequestTokenWithStatus", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val cbIdx = param.args.indexOfFirst { it != null && callbackCls.isInstance(it) }
                    if (cbIdx >= 0) {
                        log("Incognia.generateRequestTokenWithStatus перехвачен (arg[$cbIdx])")
                        param.args[cbIdx] = wrapCallback(param.args[cbIdx], "generateRequestTokenWithStatus")
                    }
                }
            })
        }.onFailure { log("hook generateRequestTokenWithStatus err: $it") }
    }

    private fun shorten(value: String): String {
        return if (value.length > 44) value.take(41) + "..." else value
    }

    private fun log(msg: String) {
        if (!ENABLE_VERBOSE_LOG) return
        runCatching { XposedBridge.log("$TAG $msg") }
            .onFailure { Log.i(TAG, msg) }
    }
}
