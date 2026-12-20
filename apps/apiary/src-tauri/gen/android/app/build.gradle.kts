plugins {
    id("com.android.application")
}

// 前端产物由 apps/apiary 的 vite 构建生成；存在时随 APK 一起打包，缺失时应用降级为原生外壳。
val frontendDist: File = rootProject.file("../../../dist")
val frontendAssets = layout.buildDirectory.dir("generated/frontendAssets").get().asFile

// 每次都同步，dist 不存在时清空目标目录，避免上一次构建的旧产物混进来。
val syncFrontendAssets = tasks.register<Sync>("syncFrontendAssets") {
    from(frontendDist)
    into(frontendAssets)
}

tasks.named("preBuild") { dependsOn(syncFrontendAssets) }

// ---------------------------------------------------------------------------------------------
// libbee_node.so：cargo 交叉编译产物随 APK 打包
//
// 从 Android 工程上溯五级是仓库根目录。每个构建类型注册一个任务：调 cargo 编译 bee-node 的
// aarch64-linux-android cdylib，把产物写进 build/generated/beeNode/<variant>/arm64-v8a/，
// 该目录作为该 variant 的 jniLibs 源目录交给 AGP。
//
// 增量由两层各管一段。任务声明全部 Rust 源文件（含 Cargo.lock）与 NDK 链接器为输入、复制后的
// .so 为输出：输入未变且产物还在时 Gradle 直接跳过，根本不调 cargo；输入变了才调，之后交给
// cargo 自己的指纹决定重链一个 crate 还是全量编译。cargo 无事可做时既不重写产物也不更新
// mtime（0.1s 内退出），因此不会反过来把 Gradle 的输入标记弄脏。
// ---------------------------------------------------------------------------------------------

val repoRoot: File = rootProject.file("../../../../..")
val beeNodeAbi = "arm64-v8a"

/** 解析 NDK 根目录：Gradle 属性 beeNode.ndk > 环境变量 > SDK 下版本号最大的一个。 */
fun resolveNdkRoot(): File {
    (findProperty("beeNode.ndk") as String?)?.let { return file(it) }
    System.getenv("ANDROID_NDK_HOME")?.let { return file(it) }
    System.getenv("ANDROID_NDK_ROOT")?.let { return file(it) }
    val sdk = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
        ?: error("未找到 NDK：请设置 ANDROID_NDK_HOME 或 ANDROID_HOME，或用 -PbeeNode.ndk=<路径> 指定")
    // 目录名形如 "<major>.<minor>.<build>"；按数值比较而不是字典序，避免 "9.0" 排在 "10.0" 之后。
    fun versionKey(name: String) = name.split('.').map { it.toIntOrNull() ?: 0 }
    fun compareVersions(first: String, second: String): Int {
        val left = versionKey(first)
        val right = versionKey(second)
        for (index in 0 until maxOf(left.size, right.size)) {
            val diff = left.getOrElse(index) { 0 }.compareTo(right.getOrElse(index) { 0 })
            if (diff != 0) return diff
        }
        return 0
    }
    val candidates = file("$sdk/ndk").listFiles { entry -> entry.isDirectory }
        ?.sortedWith { first, second -> compareVersions(first.name, second.name) }
        ?: error("$sdk/ndk 不存在：请用 sdkmanager 安装 NDK，或设置 ANDROID_NDK_HOME")
    return candidates.lastOrNull() ?: error("$sdk/ndk 为空：请用 sdkmanager 安装 NDK")
}

val androidNdkRoot = resolveNdkRoot()
val androidNdkLinker = androidNdkRoot.resolve(
    "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang",
)
check(androidNdkLinker.canExecute()) { "NDK 链接器不可执行：$androidNdkLinker" }

/** 优先用 CARGO 环境变量，其次 ~/.cargo/bin，最后 PATH。 */
fun resolveCargo(): String {
    System.getenv("CARGO")?.takeIf { File(it).canExecute() }?.let { return it }
    File(System.getProperty("user.home"), ".cargo/bin/cargo").takeIf { it.canExecute() }?.let { return it.path }
    return "cargo"
}

/** Rust 源文件：任何一处改动都会让对应的 native 任务重跑，再由 cargo 自己增量编译。 */
val rustSources = files(
    repoRoot.resolve("Cargo.toml"),
    repoRoot.resolve("Cargo.lock"),
    fileTree(repoRoot.resolve("crates")) {
        include("**/*.rs", "**/Cargo.toml", "**/build.rs")
    },
    fileTree(repoRoot.resolve("vendor")) {
        include("**/*.rs", "**/Cargo.toml", "**/build.rs", "**/*.c", "**/*.h")
    },
    // 工具链与 cargo 配置会改变编译结果；这两个路径可以不存在，Gradle 会忽略缺失的条目。
    repoRoot.resolve("rust-toolchain.toml"),
    repoRoot.resolve(".cargo/config.toml"),
)

/**
 * 注册某个构建类型的 native 任务，返回它的任务名。
 *
 * cargo 的产物是共享的（同一 target 目录），所以每个任务只负责「确保产物存在并复制到自己的
 * jniLibs 目录」，输入声明一致；两个构建类型同时构建时会各自调一次 cargo，第二次是空转。
 */
fun registerBeeNodeTask(variantName: String, cargoProfile: String): String {
    val taskName = "buildBeeNode" + variantName.replaceFirstChar { it.uppercase() }
    val linker = androidNdkLinker
    val toolchainBin = linker.parentFile
    val target = "aarch64-linux-android"
    val output = layout.buildDirectory.file("generated/beeNode/$variantName/$beeNodeAbi/libbee_node.so")
    // Cargo 从工作目录解析相对路径，绝对路径则直接使用。
    val targetDir = repoRoot.resolve(providers.environmentVariable("CARGO_TARGET_DIR").getOrElse("target"))
    val cargoArtifact = targetDir.resolve("$target/$cargoProfile/libbee_node.so")

    tasks.register<Exec>(taskName) {
        group = "build"
        description = "交叉编译 bee-node，产出 $variantName 包使用的 libbee_node.so"

        workingDir = repoRoot
        environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", linker.absolutePath)
        // cc-rs 约定：CC/AR 的环境变量名把连字符换成下划线。
        environment("CC_aarch64_linux_android", linker.absolutePath)
        environment("AR_aarch64_linux_android", toolchainBin.resolve("llvm-ar").absolutePath)
        environment("PATH", toolchainBin.absolutePath + File.pathSeparator + (System.getenv("PATH") ?: ""))
        commandLine(
            buildList {
                add(resolveCargo())
                addAll(
                    listOf(
                        "build",
                        "-p", "bee-node",
                        "--lib",
                        "--target", target,
                        "--no-default-features",
                        "--features", "connectivity,connectivity-dht",
                        "--locked",
                    ),
                )
                if (cargoProfile == "release") add("--release")
            },
        )

        inputs.files(rustSources).withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.property("cargoTargetDir", targetDir.absolutePath)
        inputs.file(linker)
        outputs.file(output)

        doLast {
            check(cargoArtifact.isFile) { "cargo 未产出 $cargoArtifact" }
            val destination = output.get().asFile
            destination.parentFile.mkdirs()
            cargoArtifact.copyTo(destination, overwrite = true)
        }
    }
    return taskName
}

android {
    namespace = "io.github.sunnysab.apiary"
    compileSdk = 36
    ndkVersion = androidNdkRoot.name

    defaultConfig {
        applicationId = "io.github.sunnysab.apiary"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.4.0"

        // 只随包分发 arm64-v8a；其它 ABI 既不构建也不打包。
        ndk.abiFilters.add(beeNodeAbi)
    }

    buildFeatures {
        buildConfig = true
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets.getByName("main").assets.directories.add(frontendAssets.absolutePath)
}

androidComponents {
    onVariants { variant ->
        val cargoProfile = if (variant.buildType == "release") "release" else "debug"
        val taskName = registerBeeNodeTask(variant.name, cargoProfile)

        variant.sources.jniLibs?.addStaticSourceDirectory(
            layout.buildDirectory.dir("generated/beeNode/${variant.name}").get().asFile.absolutePath,
        )
        // 静态源目录不会自动建立任务依赖：本 variant 的 jniLibs 合并必须先等 .so 落盘。
        tasks.matching { it.name == "merge${variant.name.replaceFirstChar { c -> c.uppercase() }}JniLibFolders" }
            .configureEach { dependsOn(taskName) }

        // 调试包保留符号表：JNI 层崩溃时的 backtrace 要能读到函数名。
        // release 仍由 AGP 剥离，1.88 MB 的调试符号不进分发产物。
        if (variant.buildType == "debug") {
            variant.packaging.jniLibs.keepDebugSymbols.add("**/libbee_node.so")
        }
    }
}

dependencies {
    implementation("androidx.core:core:1.20.0")
    implementation("androidx.activity:activity:1.13.1")
    // WebViewAssetLoader：把打包的前端产物挂在 https://appassets.androidplatform.net 下，
    // 绝对路径的 /assets/* 引用因此能正常解析，且不必开 allowFileAccess。
    implementation("androidx.webkit:webkit:1.18.0")
}
