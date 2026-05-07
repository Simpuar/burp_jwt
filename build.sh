#!/usr/bin/env bash
# Portable build: JDK 17+, downloads Montoya API if missing.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/src/main/java"
OUT="$ROOT/out"
DIST="${DIST:-$ROOT/dist}"
LIBS="$ROOT/libs"
VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
MONTOYA_VER="${MONTOYA_VER:-2025.5}"
MONTOYA_JAR="montoya-api-${MONTOYA_VER}.jar"
MONTOYA_URL="https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${MONTOYA_VER}/${MONTOYA_JAR}"
MAIN_CLASS="burp.jwt.harvester.JwtHarvester"
JAR_NAME="jwt-harvester-${VERSION}.jar"
JAR_OUT="${JAR_OUT:-$DIST/$JAR_NAME}"

if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/javac" ]]; then
  JAVAC="$JAVA_HOME/bin/javac"
  JAR_CMD="$JAVA_HOME/bin/jar"
else
  JAVAC="$(command -v javac)"
  JAR_CMD="$(command -v jar)"
fi
if [[ -z "$JAVAC" || -z "$JAR_CMD" ]]; then
  echo "ERROR: JDK 17+ required (javac + jar on PATH or JAVA_HOME set)." >&2
  exit 1
fi

mkdir -p "$LIBS" "$OUT" "$(dirname "$JAR_OUT")"

if [[ ! -f "$LIBS/$MONTOYA_JAR" ]]; then
  echo "==> Downloading Montoya API ${MONTOYA_VER}..."
  curl -fsSL "$MONTOYA_URL" -o "$LIBS/$MONTOYA_JAR"
fi

echo "==> Cleaning classes..."
rm -rf "$OUT"
mkdir -p "$OUT"

echo "==> Compiling (javac from: $JAVAC)..."
"$JAVAC" --release 17 \
  -cp "$LIBS/$MONTOYA_JAR" \
  -sourcepath "$SRC" \
  -d "$OUT" \
  $(find "$SRC" -name "*.java")

MANIFEST="$OUT/MANIFEST.MF"
{
  echo "Manifest-Version: 1.0"
  echo "Burp-Extension-Class: $MAIN_CLASS"
  echo "Implementation-Title: JWT Harvester"
  echo "Implementation-Version: $VERSION"
} > "$MANIFEST"

echo "==> Packaging $JAR_NAME..."
"$JAR_CMD" cfm "$JAR_OUT" "$MANIFEST" -C "$OUT" .

echo ""
echo "Built: $JAR_OUT"
echo "Burp: Extensions → Add → Java → select the jar above"
