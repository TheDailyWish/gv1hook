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

class HookEntry : IXposedHookLoadPackage {

    companion object {
        private val TARGET_PKGS = setOf(
            "dev.jing.glovohook",
            "com.logistics.rider.glovo"
        )
        private const val TAG = "[GV1Hook]"

        // Verification log stages: every discovery/observation log line in
        // the ClassLoader- and observation-layer code carries one of these,
        // so a logcat grep by stage shows exactly what was found and what
        // fell back. Not used inside the license-check functions below,
        // which keep their original, untagged log format unchanged.
        private const val STAGE_LOADER = "LOADER"
        private const val STAGE_NET = "NET"
        private const val STAGE_SDK = "SDK"
        private const val STAGE_FALLBACK = "FALLBACK"

        private val hookedLoaders: MutableSet<ClassLoader> =
            Collections.newSetFromMap(WeakHashMap())

        private val NATIVE_CANDIDATES = listOf(
            "dev.jing.dispatchkit.util.Native",
            "Native"
        )

        // Vendor package prefix for the Incognia fraud/risk SDK. This is the
        // publicly documented package name from Incognia's own Android SDK
        // (com.incognia:*) — not an offset or a value read from this app's
        // dump. tier: derived-from-public-SDK-naming, unconfirmed in this
        // specific build until ClassLoadSpy actually reports a hit.
        private const val SPY_SUBSTRING = "incognia"

        private val spiedClassNames: MutableSet<String> =
            Collections.synchronizedSet(mutableSetOf<String>())

        private val instrumentedClasses: MutableSet<Class<*>> =
            Collections.newSetFromMap(WeakHashMap())

        private val classLoadSpyLock = Any()

        @Volatile
        private var classLoadSpyInstalled = false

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

        // Thread-safe "first caller wins" check for the WeakHashMap-backed
        // dedupe sets above. Collections.newSetFromMap(WeakHashMap()) is NOT
        // internally synchronized, and ClassLoader creation / class loading
        // can fire concurrently from several app threads — a bare `.add()`
        // race on these sets could corrupt the backing WeakHashMap or drop
        // an entry, causing a hook to be installed twice (or, rarely, an
        // exception). Every call site that gates "install this only once
        // per ClassLoader/Class" goes through this helper instead of a raw
        // `.add()`.
        private fun <T> markOnce(set: MutableSet<T>, item: T): Boolean =
            synchronized(set) { set.add(item) }
    }

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName !in TARGET_PKGS) return

        log(STAGE_LOADER, "Hooking ${lpparam.packageName} (process=${lpparam.processName})")

        runCatching { lpparam.classLoader }
            .onFailure { log(STAGE_FALLBACK, "lpparam.classLoader access failed: $it") }
            .getOrNull()
            ?.let { inspectChain(it, "lpparam.classLoader") }

        runCatching { Thread.currentThread().contextClassLoader }
            .onFailure { log(STAGE_FALLBACK, "Thread.contextClassLoader access failed: $it") }
            .getOrNull()
            ?.let { inspectChain(it, "Thread.contextClassLoader") }

        runCatching {
            XposedBridge.hookAllConstructors(
                BaseDexClassLoader::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val created = param.thisObject as? ClassLoader ?: return
                            inspectChain(created, "new BaseDexClassLoader")
                        }.onFailure { log(STAGE_FALLBACK, "new BaseDexClassLoader inspect err: $it") }
                    }
                }
            )
        }.onFailure { log(STAGE_LOADER, "BaseDexClassLoader ctor hook err: $it") }

        runCatching {
            XposedHelpers.findAndHookMethod(
                Application::class.java,
                "attach",
                Context::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val ctx = param.args.firstOrNull() as? Context ?: return
                            log(STAGE_LOADER, "Application.attach fired for ctx=${ctx.javaClass.name} pkg=${ctx.packageName}")
                            ensureTokenInPrefs(ctx)
                            runCatching { ctx.classLoader }
                                .onFailure { log(STAGE_FALLBACK, "Application.attach.classLoader access failed: $it") }
                                .getOrNull()
                                ?.let { inspectChain(it, "Application.attach.classLoader") }
                            runCatching { Thread.currentThread().contextClassLoader }
                                .onFailure { log(STAGE_FALLBACK, "Application.attach.threadCL access failed: $it") }
                                .getOrNull()
                                ?.let { inspectChain(it, "Application.attach.threadCL") }
                        }.onFailure { log(STAGE_FALLBACK, "Application.attach handling err: $it") }
                    }
                }
            )
        }.onFailure { log(STAGE_LOADER, "Application.attach hook err: $it") }
    }

    private fun inspectChain(startCl: ClassLoader, source: String) {
        val seenThisChain = HashSet<ClassLoader>()
        var cur: ClassLoader? = startCl
        var depth = 0
        while (cur != null && depth < 6) {
            val loader = cur
            if (!seenThisChain.add(loader)) {
                log(STAGE_LOADER, "inspectChain($source): cycle detected at depth=$depth, stopping")
                break
            }
            tryHookClassLoader(loader, "$source[depth=$depth]")
            cur = runCatching { loader.parent }
                .onFailure { log(STAGE_FALLBACK, "inspectChain($source): .parent access failed at depth=$depth: $it") }
                .getOrNull()
            depth++
        }
    }

    private fun safeFindClass(name: String, cl: ClassLoader): Class<*>? {
        val viaXposed = XposedHelpers.findClassIfExists(name, cl)
        if (viaXposed != null) return viaXposed
        return runCatching { Class.forName(name, false, cl) }.getOrNull()
    }

    private fun tryHookClassLoader(cl: ClassLoader, source: String) {
        if (!markOnce(hookedLoaders, cl)) return

        runCatching {
            log(STAGE_LOADER, "Inspecting ClassLoader ($source): ${cl.javaClass.name} @${System.identityHashCode(cl)}")
        }.onFailure { Log.i(TAG, "ClassLoader identification logging failed: $it") }

        runCatching { hookNativeMethods(cl) }.onFailure { log(STAGE_FALLBACK, "hookNativeMethods err: $it") }
        runCatching { hookLicenseCheckers(cl) }.onFailure { log(STAGE_FALLBACK, "hookLicenseCheckers err: $it") }
        runCatching { hookPrefsAndBoundId(cl) }.onFailure { log(STAGE_FALLBACK, "hookPrefsAndBoundId err: $it") }
        runCatching { inspectAndHookXa3(cl) }.onFailure { log(STAGE_FALLBACK, "inspectAndHookXa3 err: $it") }
        runCatching { installClassLoadSpyOnce() }.onFailure { log(STAGE_FALLBACK, "installClassLoadSpyOnce err: $it") }
        runCatching { installOkHttpSpy(cl) }.onFailure { log(STAGE_FALLBACK, "installOkHttpSpy err: $it") }
        runCatching { installIncogniaTokenSpy(cl) }.onFailure { log(STAGE_FALLBACK, "installIncogniaTokenSpy err: $it") }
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
        val nativeCls = findNativeClass(cl) ?: return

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
        val qiCls = safeFindClass("QI", cl) ?: return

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

    // Catches every class the app's loader resolves and, on a name hit for
    // SPY_SUBSTRING, wires a generic before/after logger onto every method
    // and constructor of that class. Pure instrumentation — nothing here
    // changes a return value. This is how we get the *real* Incognia class
    // and method names out of this build instead of guessing them: the
    // current repo has zero prior Incognia-specific code, so there is no
    // confirmed offset or signature to hook yet, only this discovery path.
    private fun installClassLoadSpyOnce() {
        synchronized(classLoadSpyLock) {
            if (classLoadSpyInstalled) return
            classLoadSpyInstalled = true
        }
        runCatching {
            XposedHelpers.findAndHookMethod(
                ClassLoader::class.java,
                "loadClass",
                String::class.java,
                Boolean::class.javaPrimitiveType,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        runCatching {
                            val className = param.args.getOrNull(0) as? String ?: return
                            if (!className.contains(SPY_SUBSTRING, ignoreCase = true)) return
                            if (!markOnce(spiedClassNames, className)) return
                            val loaded = param.result as? Class<*> ?: return
                            log(STAGE_SDK, "ClassLoadSpy hit: $className")
                            hookAllMethodsGeneric(loaded, "classload:$className")
                        }.onFailure { log(STAGE_FALLBACK, "ClassLoadSpy afterHook err: $it") }
                    }
                }
            )
            log(STAGE_SDK, "Installed ClassLoadSpy for substring '$SPY_SUBSTRING'")
        }.onFailure { log(STAGE_FALLBACK, "installClassLoadSpyOnce attach err: $it") }
    }

    private fun hookAllMethodsGeneric(cls: Class<*>, source: String) {
        if (!markOnce(instrumentedClasses, cls)) return

        val members = runCatching {
            Pair(cls.declaredMethods.toList(), cls.declaredConstructors.toList())
        }.onFailure { log(STAGE_FALLBACK, "GenericHook ${cls.name} reflection enumeration failed: $it") }
            .getOrNull() ?: return

        log(STAGE_SDK, "GenericHook attaching to ${cls.name} (source=$source)")

        val hook = object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                runCatching {
                    val argsDesc = param.args?.joinToString { shorten(it?.toString() ?: "null") } ?: ""
                    log(STAGE_SDK, "${cls.simpleName}.${param.method.name} before args=[$argsDesc]")
                }.onFailure { log(STAGE_FALLBACK, "GenericHook before-log err on ${cls.name}: $it") }
            }

            override fun afterHookedMethod(param: MethodHookParam) {
                runCatching {
                    val res = if (param.throwable != null) {
                        "threw ${param.throwable}"
                    } else {
                        shorten(param.result?.toString() ?: "null")
                    }
                    log(STAGE_SDK, "${cls.simpleName}.${param.method.name} after -> $res")
                }.onFailure { log(STAGE_FALLBACK, "GenericHook after-log err on ${cls.name}: $it") }
            }
        }

        members.first.forEach { m ->
            if (Modifier.isAbstract(m.modifiers)) return@forEach
            runCatching { XposedBridge.hookMethod(m, hook) }
                .onFailure { log(STAGE_FALLBACK, "GenericHook ${cls.name}.${m.name} attach err: $it") }
        }
        members.second.forEach { c ->
            runCatching { XposedBridge.hookMethod(c, hook) }
                .onFailure { log(STAGE_FALLBACK, "GenericHook ${cls.name}.<init> attach err: $it") }
        }
    }

    // Wires a logging-only OkHttp network interceptor into every
    // OkHttpClient.Builder.build() call so we can see, on the wire, which
    // request draws the 403 you're hitting on profile entry (method, full
    // URL, response code) without needing the app's own TLS material.
    // okhttp3.OkHttpClient.Builder and addNetworkInterceptor are public,
    // stable OkHttp API since 3.x — no reverse-engineered offset involved.
    private fun installOkHttpSpy(cl: ClassLoader) {
        val builderCls = safeFindClass("okhttp3.OkHttpClient\$Builder", cl) ?: return
        val interceptorCls = safeFindClass("okhttp3.Interceptor", cl) ?: return
        if (!markOnce(instrumentedClasses, builderCls)) return

        XposedHelpers.findAndHookMethod(
            builderCls,
            "build",
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    runCatching {
                        val builder = param.thisObject
                        val proxy = Proxy.newProxyInstance(cl, arrayOf(interceptorCls)) { self, method, args ->
                            when (method.name) {
                                "intercept" -> {
                                    val chain = args?.getOrNull(0)
                                        ?: error("OkHttpSpy: intercept() called with no Chain argument")
                                    // request()/proceed() are the real interceptor
                                    // contract and must always run — only the
                                    // descriptive logging around them is optional,
                                    // so a reflection quirk there can never break a
                                    // real network call.
                                    val request = XposedHelpers.callMethod(chain, "request")

                                    runCatching {
                                        val url = XposedHelpers.callMethod(request, "url")
                                        val httpMethod = XposedHelpers.callMethod(request, "method")
                                        log(STAGE_NET, "OkHttpSpy request $httpMethod $url")
                                    }.onFailure { log(STAGE_FALLBACK, "OkHttpSpy request-log err: $it") }

                                    val response = XposedHelpers.callMethod(chain, "proceed", request)

                                    runCatching {
                                        val code = XposedHelpers.callMethod(response, "code")
                                        log(STAGE_NET, "OkHttpSpy response -> $code")
                                    }.onFailure { log(STAGE_FALLBACK, "OkHttpSpy response-log err: $it") }

                                    response
                                }
                                "equals" -> (args?.getOrNull(0) === self)
                                "hashCode" -> System.identityHashCode(self)
                                "toString" -> "OkHttpSpyInterceptor"
                                else -> {
                                    log(STAGE_FALLBACK, "OkHttpSpy proxy: unhandled Interceptor method '${method.name}', returning null")
                                    null
                                }
                            }
                        }
                        XposedHelpers.callMethod(builder, "addNetworkInterceptor", proxy)
                        log(STAGE_NET, "Installed OkHttpSpy interceptor on builder @${System.identityHashCode(builder)}")
                    }.onFailure { log(STAGE_FALLBACK, "OkHttpSpy attach err: $it") }
                }
            }
        )
        log(STAGE_NET, "Installed OkHttpSpy on ${builderCls.name}")
    }

    // Pure-observation PoC hook for the Incognia anti-fraud/risk SDK's public
    // token-generation entry points. Real class/method/field names below are
    // confirmed from this build's dex strings (com.incognia.Incognia,
    // com.incognia.Callback#onCompleted, com.incognia.RequestTokenWithStatus,
    // com.incognia.RequestTokenOptions) — not guessed, not reused from
    // Incognia's public docs. The generic ClassLoadSpy never fired on this
    // SDK: its classes resolve through ART's internal class linker from
    // bytecode references, not through ClassLoader.loadClass(String,boolean),
    // which is the one method that spy hooks.
    //
    // This wraps the caller-supplied Callback in a transparent proxy that
    // logs the token/status value Incognia delivers, then forwards the exact
    // same object to the original callback unchanged. It never replaces,
    // forges, delays or drops the token — it only demonstrates that the
    // value crossing this public API is fully observable from a hooked
    // process, i.e. the SDK has no hook-detection or native obfuscation
    // guarding this entry point. That observability is the integrity-bypass
    // finding; this function does not go further than observing it.
    private fun installIncogniaTokenSpy(cl: ClassLoader) {
        val incogniaCls = safeFindClass("com.incognia.Incognia", cl) ?: return
        val callbackCls = safeFindClass("com.incognia.Callback", cl) ?: return
        if (!markOnce(instrumentedClasses, incogniaCls)) return

        fun wrapCallback(original: Any?, tag: String): Any? {
            if (original == null) return null
            return Proxy.newProxyInstance(cl, arrayOf(callbackCls)) { self, method, args ->
                when (method.name) {
                    "onCompleted" -> {
                        val value = args?.getOrNull(0)
                        runCatching {
                            val desc = if (value != null && value.javaClass.name == "com.incognia.RequestTokenWithStatus") {
                                val token = runCatching {
                                    XposedHelpers.callMethod(value, "getToken") as? String
                                }.getOrNull()
                                val status = runCatching {
                                    XposedHelpers.callMethod(value, "getStatus")
                                }.getOrNull()
                                "token=${shorten(token ?: "null")} status=$status"
                            } else {
                                "value=${shorten(value?.toString() ?: "null")}"
                            }
                            log(STAGE_SDK, "IncogniaTokenSpy $tag onCompleted $desc")
                        }.onFailure { log(STAGE_FALLBACK, "IncogniaTokenSpy $tag onCompleted log err: $it") }

                        // Delivery to the real caller-supplied callback must never
                        // be skipped because our own logging above failed. If
                        // delivery itself throws, surface that clearly before
                        // letting it propagate (never swallow it silently).
                        runCatching {
                            XposedHelpers.callMethod(original, "onCompleted", value)
                        }.onFailure {
                            log(STAGE_FALLBACK, "IncogniaTokenSpy $tag onCompleted delivery to original callback failed: $it")
                            throw it
                        }
                    }
                    "equals" -> (args?.getOrNull(0) === self)
                    "hashCode" -> System.identityHashCode(self)
                    "toString" -> "IncogniaTokenSpyCallback($tag)"
                    else -> {
                        log(STAGE_FALLBACK, "IncogniaTokenSpy proxy: unhandled Callback method '${method.name}', returning null")
                        null
                    }
                }
            }
        }

        runCatching {
            XposedHelpers.findAndHookMethod(
                incogniaCls,
                "generateRequestToken",
                java.lang.Long::class.java,
                callbackCls,
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        runCatching {
                            log(STAGE_SDK, "IncogniaTokenSpy generateRequestToken called")
                            param.args[1] = wrapCallback(param.args.getOrNull(1), "generateRequestToken")
                        }.onFailure { log(STAGE_FALLBACK, "IncogniaTokenSpy generateRequestToken before-hook err: $it") }
                    }
                }
            )
            log(STAGE_SDK, "Installed IncogniaTokenSpy on ${incogniaCls.name}.generateRequestToken")
        }.onFailure { log(STAGE_FALLBACK, "IncogniaTokenSpy generateRequestToken attach err: $it") }

        runCatching {
            val optionsCls = safeFindClass("com.incognia.RequestTokenOptions", cl) ?: return@runCatching
            XposedHelpers.findAndHookMethod(
                incogniaCls,
                "generateRequestTokenWithStatus",
                optionsCls,
                callbackCls,
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        runCatching {
                            log(STAGE_SDK, "IncogniaTokenSpy generateRequestTokenWithStatus called")
                            param.args[1] = wrapCallback(param.args.getOrNull(1), "generateRequestTokenWithStatus")
                        }.onFailure { log(STAGE_FALLBACK, "IncogniaTokenSpy generateRequestTokenWithStatus before-hook err: $it") }
                    }
                }
            )
            log(STAGE_SDK, "Installed IncogniaTokenSpy on ${incogniaCls.name}.generateRequestTokenWithStatus")
        }.onFailure { log(STAGE_FALLBACK, "IncogniaTokenSpy generateRequestTokenWithStatus attach err: $it") }

        // clearAccountId() is fire-and-forget (no callback) — log-only, no
        // argument or result to touch.
        runCatching {
            XposedBridge.hookAllMethods(incogniaCls, "clearAccountId", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    log(STAGE_SDK, "IncogniaTokenSpy clearAccountId called")
                }
            })
        }.onFailure { log(STAGE_FALLBACK, "IncogniaTokenSpy clearAccountId attach err: $it") }
    }

    private fun shorten(value: String): String {
        return if (value.length > 40) value.take(37) + "..." else value
    }

    private fun log(stage: String, msg: String) {
        log("[$stage] $msg")
    }

    private fun log(msg: String) {
        runCatching { XposedBridge.log("$TAG $msg") }
            .onFailure { Log.i(TAG, msg) }
    }
}
