plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.dune.client"
    compileSdk = 35
    defaultConfig {
        applicationId = "org.dune.client"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = System.getenv("DUNE_UNIVERSAL_APK") == "1"
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug { isMinifyEnabled = false }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    packagingOptions { jniLibs { useLegacyPackaging = true } }
    System.getenv("DUNE_JUMPJUMP_ASSET_DIR")?.let {
        sourceSets["main"].assets.srcDir(it)
    }
    val jumpjumpNativeDir = System.getenv("DUNE_JUMPJUMP_NATIVE_DIR")
    if (jumpjumpNativeDir.isNullOrBlank()) {
        sourceSets["main"].jniLibs.setSrcDirs(listOf("src/main/jniLibs"))
    } else {
        sourceSets["main"].jniLibs.setSrcDirs(listOf(jumpjumpNativeDir))
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.16.0")
    implementation(files(System.getenv("DUNE_JUMPJUMP_AAR") ?: "libs/libbox.aar"))
}
