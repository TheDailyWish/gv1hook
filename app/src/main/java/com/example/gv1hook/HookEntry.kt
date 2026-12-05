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

// Главный Вход Ритуала: Точка входа Xposed для снятия лицензионных ограничений
class HookEntry : IXposedHookLoadPackage {

    companion object {
        private const val TARGET_LICENSE_PKG = "dev.jing.glovohook"
        private const val TAG = "[GV1Hook:License]"

        // Переключатель телеметрии: выключи в проде, чтобы оставить только обход лицензии
        private const val ENABLE_VERBOSE_LOG = true

        private const val KEY_TOKEN = "license_token"
        private const val KEY_BOUND_ID = "license_bound_id"

        private val hookedLoaders: MutableSet<ClassLoader> =
            Collections.newSetFromMap(WeakHashMap())

        private val NATIVE_CANDIDATES = listOf(
            "dev.jing.dispatchkit.util.Native",
            "Native"
        )

        // Печать Вечности: Формируем валидный по структуре токен с префиксом GV1.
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
        // Фокусируемся строго на целевом пакете снятия лицензии
        if (lpparam.packageName != TARGET_LICENSE_PKG) return

        log("Захват процесса ${lpparam.packageName} (${lpparam.processName})")

        lpparam.classLoader?.let { inspectChain(it, "lpparam.classLoader") }
        Thread.currentThread().contextClassLoader?.let { inspectChain(it, "Thread.contextClassLoader") }

        // Ловец Новых Загрузчиков: Динамически подгружаемые DEX/ClassLoader тоже попадают под чары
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
        }.onFailure { log("Ошибка перехвата BaseDexClassLoader: $it") }

        // Ранний Приворот Контекста: Прописываем токен в SharedPreferences до старта компонентов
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
                        }
                    }
                }
            )
        }.onFailure { log("Ошибка перехвата Application.attach: $it") }
    }

    private fun inspectChain(startCl: ClassLoader, source: String) {
        var cur: ClassLoader? = startCl
        var depth = 0
        while (cur != null && depth < 6) {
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
    }

    private fun findNativeClass(cl: ClassLoader): Class<*>? {
        for (name in NATIVE_CANDIDATES) {
            val found = safeFindClass(name, cl)
            if (found != null) return found
        }
        return null
    }

    // Печать Натива: Обнуляем код ошибки (0 = успех) в 4-аргументном Native.c
    private fun hookNativeGuard(cl: ClassLoader) {
        val nativeCls = findNativeClass(cl) ?: return

        XposedBridge.hookAllMethods(nativeCls, "c", object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.args.size == 4 && param.result is Int) {
                        val orig = param.result
                        param.result = 0
                        log("${nativeCls.simpleName}.c(4 args): $orig -> 0")
                    }
                }
            }
        })
    }

    // Снятие Замков QI: Подставляем токен в QI.D3, возвращаем 0 / true в проверках лицензии
    private fun hookQiCheckers(cl: ClassLoader) {
        val qiCls = safeFindClass("QI", cl) ?: return

        XposedBridge.hookAllMethods(qiCls, "D3", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.args.size >= 2 && param.args[1] is String) {
                        val cur = param.args[1] as String
                        if (cur.isBlank() || !cur.startsWith("GV1.")) {
                            param.args[1] = PERPETUAL_TOKEN
                            log("QI.D3 arg[1] подменён на PERPETUAL_TOKEN")
                        }
                    }
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.result is Int) {
                        val orig = param.result
                        param.result = 0
                        log("QI.D3 result: $orig -> 0")
                    }
                }
            }
        })

        XposedBridge.hookAllMethods(qiCls, "H2", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    val ctx = param.args.firstOrNull() as? Context
                    if (ctx != null) {
                        ensureLicensePrefs(ctx, boundId = null)
                    }
                }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    if (param.result is Boolean) {
                        val orig = param.result
                        param.result = true
                        log("QI.H2 result: $orig -> true")
                    }
                }
            }
        })
    }

    // Иллюзия Хранилища: Перехватываем чтение лицензионных ключей из SharedPreferences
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
                                log("SharedPreferences.getString($KEY_TOKEN) -> PERPETUAL_TOKEN")
                            }
                        } else if (key == KEY_BOUND_ID) {
                            val current = param.result as? String
                            if (current.isNullOrBlank()) {
                                val fallback = param.args.getOrNull(1) as? String
                                if (!fallback.isNullOrBlank()) {
                                    param.result = fallback
                                }
                            }
                        }
                    }
                }
            }
        )
    }

    // Укрощение Xa3: Синхронизируем статические поля J/M и SharedPreferences после вызова Xa3.K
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
                    log("Xa3.K синхронизирован: devId=${shorten(devId ?: "")}, token=${shorten(finalToken)}")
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

    private fun shorten(value: String): String {
        return if (value.length > 40) value.take(37) + "..." else value
    }

    private fun log(msg: String) {
        if (!ENABLE_VERBOSE_LOG) return
        runCatching { XposedBridge.log("$TAG $msg") }
            .onFailure { Log.i(TAG, msg) }
    }
}
