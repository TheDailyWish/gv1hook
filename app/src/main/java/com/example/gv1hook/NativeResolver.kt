package com.example.gv1hook

import android.content.Context
import android.util.Log
import java.lang.ref.WeakReference
import java.lang.reflect.Method
import java.util.Collections
import java.util.WeakHashMap

/**
 * Разрешение dev.jing.dispatchkit.util.Native внутри чужого процесса.
 *
 * Почему не хватает простого обхода: модуль Gi4 внутри com.logistics.rider.glovo
 * держит свой dex в изолированном ClassLoader'е, которого нет ни в
 * ActivityThread.mAllApplications, ни в цепочке parent'ов загрузчика приложения.
 * Поэтому: широкий обход + watcher на loadClass/forName + повторный опрос.
 */
object NativeResolver {
    private const val TAG = "GV1Hook"
    private const val TARGET = "dev.jing.dispatchkit.util.Native"
    private const val MODULE_PKG = "dev.jing.glovohook"

    private val seen = Collections.newSetFromMap(WeakHashMap<ClassLoader, Boolean>())
    @Volatile private var classRef: WeakReference<Class<*>>? = null
    @Volatile private var onFound: ((Class<*>) -> Unit)? = null

    fun resolve(appLoader: ClassLoader, ctx: Context?, found: (Class<*>) -> Unit): Class<*>? {
        onFound = found

        // уже загружен где-то в процессе?
        val hit = scan(appLoader) ?: scanThreads()
        if (hit != null) { deliver(hit); return hit }

        installWatcher(appLoader)
        if (ctx != null) prewarmFromModuleApk(ctx, appLoader)

        // повторный опрос: Gi4 может грузить dex позже первого кадра
        val deadline = System.currentTimeMillis() + 8_000
        Thread {
            while (System.currentTimeMillis() < deadline) {
                val c = scan(appLoader) ?: scanThreads()
                if (c != null) { deliver(c); return@Thread }
                try { Thread.sleep(150) } catch (_: InterruptedException) { return@Thread }
            }
            Log.w(TAG, "NativeResolver: $TARGET не появился за 8с — полагаемся на watcher")
        }.apply { isDaemon = true; name = "gv1-native-resolver" }.start()

        return null
    }

    private fun deliver(c: Class<*>) {
        if (classRef?.get() === c) return
        classRef = WeakReference(c)
        Log.i(TAG, "NativeResolver: класс найден через ${c.classLoader?.javaClass?.name}")
        onFound?.invoke(c)
    }

    /** Все загрузчики, которые можно достать без нативных трюков. */
    private fun loaders(appLoader: ClassLoader): List<ClassLoader> {
        val out = LinkedHashSet<ClassLoader>()
        fun add(cl: ClassLoader?) {
            var cur: ClassLoader? = cl
            var depth = 0
            while (cur != null && depth++ < 8) { out += cur; cur = cur.parent }
        }
        add(appLoader)
        add(Thread.currentThread().contextClassLoader)
        add(javaClass.classLoader)
        add(ClassLoader.getSystemClassLoader())

        try { // ActivityThread.mAllApplications -> Application.getClassLoader()
            val at = Class.forName("android.app.ActivityThread")
            val th = at.getMethod("currentActivityThread").invoke(null)
            val f = at.getDeclaredField("mAllApplications").apply { isAccessible = true }
            (f.get(th) as? List<*>)?.forEach { app ->
                try {
                    val c = app?.javaClass?.getMethod("getClassLoader")?.invoke(app)
                    if (c is ClassLoader) add(c)
                } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {}

        try { // LoadedApk в mPackages: чужие пакеты, загруженные в этот процесс
            val at = Class.forName("android.app.ActivityThread")
            val th = at.getMethod("currentActivityThread").invoke(null)
            val f = at.getDeclaredField("mPackages").apply { isAccessible = true }
            val map = f.get(th) as? Map<*, *>
            map?.values?.forEach { wr ->
                try {
                    val loadedApk = (wr as? WeakReference<*>)?.get() ?: wr
                    val c = loadedApk?.javaClass?.getMethod("getClassLoader")?.invoke(loadedApk)
                    if (c is ClassLoader) add(c)
                } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {}

        return out.toList()
    }

    private fun scan(appLoader: ClassLoader): Class<*>? {
        for (cl in loaders(appLoader)) {
            seen += cl
            try {
                return Class.forName(TARGET, false, cl)
            } catch (_: ClassNotFoundException) {
            } catch (_: Throwable) {}
        }
        return null
    }

    /** Загрузчики, выставленные в потоках, которые модуль мог создать сам. */
    private fun scanThreads(): Class<*>? = try {
        Thread.getAllStackTraces().keys.mapNotNull { it.contextClassLoader }.firstNotNullOfOrNull { cl ->
            try { Class.forName(TARGET, false, cl) } catch (_: Throwable) { null }
        }
    } catch (_: Throwable) { null }

    /**
     * Ключевой слой: хук на loadClass/forName. ART резолвит внутри dex напрямую,
     * но межdex-загрузки и явные loadClass/forName идут через Java — их и ловим.
     */
    private fun installWatcher(appLoader: ClassLoader) {
        val cb = object : de.robv.android.xposed.XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                val name = when (val a0 = param.args.getOrNull(0)) {
                    is String -> a0
                    else -> return
                }
                if (name != TARGET) return
                val c = param.result as? Class<*> ?: return
                if (classRef?.get() === c) return
                Log.i(TAG, "watcher: перехвачен $TARGET через ${param.method?.declaringClass?.name}")
                deliver(c)
            }
        }
        try {
            de.robv.android.xposed.XposedBridge.hookAllMethods(ClassLoader::class.java, "loadClass", cb)
        } catch (_: Throwable) {}
        try {
            // Class.forName(String) и Class.forName(String, boolean, ClassLoader)
            val f = Class::class.java
            for (m in f.declaredMethods) {
                if (m.name != "forName") continue
                @Suppress("UNCHECKED_CAST")
                de.robv.android.xposed.XposedBridge.hookMethod(m, cb as de.robv.android.xposed.XC_MethodHook)
            }
        } catch (_: Throwable) {}
    }

    /**
     * Прогрев: берём sourceDir модуля и создаём свой DexClassLoader.
     * ВАЖНО: это ДРУГАЯ копия класса, для перехвата вызовов Gi4 она не годится —
     * нужна только чтобы (а) вытащить nativeLibraryDir модуля, (б) принудительно
     * заставить ART поднять .so в этом процессе, после чего сработает хук по JNI.
     */
    private fun prewarmFromModuleApk(ctx: Context, appLoader: ClassLoader) {
        try {
            val ai = ctx.packageManager.getApplicationInfo(MODULE_PKG, 0)
            Log.i(TAG, "prewarm: sourceDir=${ai.sourceDir} nativeLib=${ai.nativeLibraryDir}")
            val dl = dalvik.system.DexClassLoader(
                ai.sourceDir, ai.nativeLibraryDir, ai.sourceDir, appLoader
            )
            val copy = Class.forName(TARGET, false, dl)
            Log.i(TAG, "prewarm: копия класса поднята (${copy.classLoader?.javaClass?.name})")
            // форсируем загрузку либы, если она ещё не в процессе
            try {
                System.loadLibrary("dispatchkit")
                Log.i(TAG, "prewarm: libdispatchkit загружена")
            } catch (e: Throwable) {
                Log.i(TAG, "prewarm: libdispatchkit не поднялась: ${e.message}")
            }
        } catch (_: Throwable) {}
    }
}
