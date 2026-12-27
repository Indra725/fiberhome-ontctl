#!/usr/bin/env bash
# Bangun DAFFIYANER-ONT.apk (standalone, tanpa Termux, minSdk 21 / Android 5.0+).
# Bisa dijalankan di Linux / GitHub Actions (ANDROID_HOME) maupun di Termux.
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
BT=""
if [ -n "$SDK" ] && [ -d "$SDK/build-tools" ]; then
  BT="$(ls -1 "$SDK/build-tools" | sort -V | tail -n 1)"
  BT="$SDK/build-tools/$BT"
fi

AAPT="${AAPT:-$(command -v aapt || true)}"
D8="${D8:-$(command -v d8 || true)}"
APKSIGNER="${APKSIGNER:-$(command -v apksigner || true)}"
ZIPALIGN="${ZIPALIGN:-$(command -v zipalign || true)}"

[ -z "$AAPT" ] && [ -n "$BT" ] && [ -x "$BT/aapt" ] && AAPT="$BT/aapt"
[ -z "$D8" ] && [ -n "$BT" ] && [ -x "$BT/d8" ] && D8="$BT/d8"
[ -z "$APKSIGNER" ] && [ -n "$BT" ] && [ -x "$BT/apksigner" ] && APKSIGNER="$BT/apksigner"
[ -z "$ZIPALIGN" ] && [ -n "$BT" ] && [ -x "$BT/zipalign" ] && ZIPALIGN="$BT/zipalign"

if [ -n "${AAPT_JAR:-}" ]; then
  JAR="$AAPT_JAR"
elif [ -n "$SDK" ] && [ -d "$SDK/platforms" ]; then
  PLAT="$(ls -1 "$SDK/platforms" | sort -V | tail -n 1)"
  JAR="$SDK/platforms/$PLAT/android.jar"
else
  JAR="/data/data/com.termux/files/usr/share/java/android.jar"
fi

for tool in "$AAPT" "$D8" "$APKSIGNER"; do
  if [ -z "$tool" ] || [ ! -x "$tool" ]; then
    echo "[x] Tool Android SDK tidak ditemukan (butuh aapt, d8, apksigner)." >&2
    exit 1
  fi
done
if [ ! -f "$JAR" ]; then
  echo "[x] android.jar tidak ditemukan di: $JAR" >&2
  exit 1
fi

OUT="${OUT_DIR:-out}"
APK_NAME="${APK_NAME:-DAFFIYANER-ONT.apk}"
GEN="$OUT/gen"
CLS="$OUT/classes"
rm -rf "$GEN" "$CLS" "$OUT/classes.dex" "$OUT/ont.unsigned.apk" "$OUT/ont.aligned.apk" "$OUT/$APK_NAME"
mkdir -p "$OUT" "$GEN" "$CLS"

echo "[1/6] resource + R.java ($JAR)"
"$AAPT" package -f -m -J "$GEN" -M AndroidManifest.xml -S res -A assets -I "$JAR"

echo "[2/6] javac"
JAVA_FILES=()
while IFS= read -r f; do
  JAVA_FILES+=("$f")
done < <(find "$GEN" src -name '*.java' | sort)
javac -source 8 -target 8 -classpath "$JAR" -d "$CLS" "${JAVA_FILES[@]}"

echo "[3/6] dex (d8)"
CLASS_FILES=()
while IFS= read -r f; do
  CLASS_FILES+=("$f")
done < <(find "$CLS" -name '*.class' | sort)
"$D8" --min-api 21 --release --lib "$JAR" --output "$OUT" "${CLASS_FILES[@]}"

echo "[4/6] kemas resource+assets"
"$AAPT" package -f -M AndroidManifest.xml -S res -A assets -I "$JAR" -F "$OUT/ont.unsigned.apk"

echo "[5/6] sisipkan classes.dex + align"
( cd "$OUT" && zip -q -j ont.unsigned.apk classes.dex )
INPUT_APK="$OUT/ont.unsigned.apk"
if [ -n "$ZIPALIGN" ] && [ -x "$ZIPALIGN" ]; then
  "$ZIPALIGN" -f 4 "$OUT/ont.unsigned.apk" "$OUT/ont.aligned.apk"
  INPUT_APK="$OUT/ont.aligned.apk"
fi

echo "[6/6] tanda tangan"
KS="${KEYSTORE:-$OUT/daffi.keystore}"
KS_PASS="${KEYSTORE_PASS:-daffiyaner}"
KS_ALIAS="${KEY_ALIAS:-daffi}"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -alias "$KS_ALIAS" -keyalg RSA \
    -keysize 2048 -validity 10000 -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -dname "CN=DAFFIYANER,OU=ONT,O=DAFFIYANER,C=ID" -noprompt >/dev/null 2>&1
fi
"$APKSIGNER" sign --ks "$KS" --ks-pass "pass:$KS_PASS" \
  --key-pass "pass:$KS_PASS" --out "$OUT/$APK_NAME" "$INPUT_APK"

echo "BERHASIL -> $OUT/$APK_NAME"
"$APKSIGNER" verify --print-certs "$OUT/$APK_NAME" | head -3
