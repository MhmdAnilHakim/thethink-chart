#!/bin/bash
# Bangun THETHINK-CHART.apk (pembungkus WebView) tanpa Gradle.
# Perlu JDK 17 + Android platform 34 + build-tools 34 di alat/
# (atau sesuaikan JAVA_HOME/BT/ANDROID_JAR). Keystore di build/,
# tidak pernah masuk repo.
set -e
cd "$(dirname "$0")"
export JAVA_HOME="${JAVA_HOME:-$PWD/alat/jdk-17.0.21.1+2}"
export PATH="$JAVA_HOME/bin:$PATH"
BT="${BT:-alat/sdk/build-tools/34.0.0}"
JAR="${ANDROID_JAR:-alat/sdk/platforms/android-34/android.jar}"
mkdir -p build/kelas
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/tanpa-tanda.apk -I "$JAR" \
  --manifest AndroidManifest.xml build/res.zip --java build/gen
javac -encoding UTF-8 -cp "$JAR" -d build/kelas \
  $(find src build/gen -name '*.java')
"$BT/d8" --lib "$JAR" --output build $(find build/kelas -name '*.class')
python3 - <<'PY'
import zipfile, shutil
shutil.copy("build/tanpa-tanda.apk", "build/mentah.apk")
with zipfile.ZipFile("build/mentah.apk", "a") as z:
    z.write("build/classes.dex", "classes.dex")
PY
"$BT/zipalign" -f 4 build/mentah.apk build/sejajar.apk
if [ ! -f build/thethink-chart.keystore ]; then
  PASS=$(python3 -c "import secrets;print(secrets.token_urlsafe(24))")
  echo "$PASS" > build/.sandi-keystore; chmod 600 build/.sandi-keystore
  keytool -genkeypair -keystore build/thethink-chart.keystore \
    -alias thethink -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$PASS" -keypass "$PASS" \
    -dname "CN=THETHINK CHART, O=THETHINK, C=ID"
fi
PASS=$(cat build/.sandi-keystore)
"$BT/apksigner" sign --ks build/thethink-chart.keystore \
  --ks-pass "pass:$PASS" --key-pass "pass:$PASS" \
  --out THETHINK-CHART.apk build/sejajar.apk
"$BT/apksigner" verify THETHINK-CHART.apk
echo "APK siap: THETHINK-CHART.apk"
