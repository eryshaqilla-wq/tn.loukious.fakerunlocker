plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "tn.loukious.fakerunlocker"
    compileSdk = 35

    defaultConfig {
        applicationId = "tn.loukious.fakerunlocker"
        minSdk = 30
        targetSdk = 35
        versionCode = 2
        versionName = "1.1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
    kotlinOptions {
        jvmTarget = "21"
    }
    buildFeatures {
    }
    packaging {
        resources {
            merges += "META-INF/xposed/*"
        }
    }
}

base.archivesName.set("FakerUnlocker-v${android.defaultConfig.versionName}")

dependencies {
    compileOnly("io.github.libxposed:api:102.0.0")
    implementation(libs.androidx.core.ktx)
    implementation("org.luckypray:dexkit:2.1.0")
}
