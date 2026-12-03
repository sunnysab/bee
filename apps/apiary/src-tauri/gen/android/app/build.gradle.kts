plugins {
    id("com.android.application")
}

// 前端产物由 apps/apiary 的 vite 构建生成；存在时随 APK 一起打包，缺失时应用降级为原生外壳。
val frontendDist = rootProject.file("../../../dist")
val frontendAssets = layout.buildDirectory.dir("generated/frontendAssets").get().asFile

// 每次都同步，dist 不存在时清空目标目录，避免上一次构建的旧产物混进来。
val syncFrontendAssets = tasks.register<Sync>("syncFrontendAssets") {
    from(frontendDist)
    into(frontendAssets)
}

tasks.named("preBuild") { dependsOn(syncFrontendAssets) }

android {
    namespace = "io.github.sunnysab.apiary"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.sunnysab.apiary"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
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

    sourceSets.getByName("main").assets.srcDir(frontendAssets)
}

dependencies {
    implementation("androidx.core:core:1.18.0")
    implementation("androidx.activity:activity:1.13.0")
    // WebViewAssetLoader：把打包的前端产物挂在 https://appassets.androidplatform.net 下，
    // 绝对路径的 /assets/* 引用因此能正常解析，且不必开 allowFileAccess。
    implementation("androidx.webkit:webkit:1.18.0")
}
