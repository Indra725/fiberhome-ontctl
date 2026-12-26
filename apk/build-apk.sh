#!/data/data/com.termux/files/usr/bin/bash
# Bangun DAFFIYANER ONT.apk di Termux (minSdk 21 / Android 5.0+).
set -e
cd "$(dirname "$0")"
JAR="${AAPT_JAR:-/data/data/com.termux/files/usr/share/java/android.jar}"
# Pakai android.jar SDK (berisi tabel resource) bila ada:
if [ -n "${AAPT_JAR:-}" ]; then JAR="$AAPT_JAR"; fi
OUT=out; GEN=gen; CLS=classes
rm -rf "$OUT" "$GEN" "$CLS"; mkdir -p "$OUT" "$GEN" "$CLS"

echo "[1/6] resource + R.java"
aapt package -f -m -J "$GEN" -M AndroidManifest.xml -S res -A assets -I "$JAR"

echo "[2/6] javac"
javac -source 8 -target 8 -classpath "$JAR" -d "$CLS" \
  "$GEN/io/daffiyaner/ont/R.java" src/io/daffiyaner/ont/MainActivity.java

echo "[3/6] dex (d8)"
d8 --release --lib "$JAR" --output "$OUT" $(find "$CLS" -name '*.class')

echo "[4/6] kemas resource+assets"
aapt package -f -M AndroidManifest.xml -S res -A assets -I "$JAR" -F "$OUT/ont.unsigned.apk"

echo "[5/6] sisipkan classes.dex"
( cd "$OUT" && zip -q -j ont.unsigned.apk classes.dex )

echo "[6/6] tanda tangan"
keytool -genkeypair -keystore "$OUT/daffi.keystore" -alias daffi -keyalg RSA \
  -keysize 2048 -validity 10000 -storepass daffiyaner -keypass daffiyaner \
  -dname "CN=DAFFIYANER,OU=ONT,O=DAFFIYANER,C=ID" -noprompt >/dev/null 2>&1 || true
apksigner sign --ks "$OUT/daffi.keystore" --ks-pass pass:daffiyaner \
  --key-pass pass:daffiyaner --out "$OUT/DAFFIYANER-ONT.apk" "$OUT/ont.unsigned.apk"

echo "BERHASIL -> $OUT/DAFFIYANER-ONT.apk"
apksigner verify --print-certs "$OUT/DAFFIYANER-ONT.apk" | head -3
