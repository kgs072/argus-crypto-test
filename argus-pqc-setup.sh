#!/usr/bin/env bash
# Argus RedTeam — C/C++ PQC 라이브러리 설치 스크립트
set -e

INSTALL_DIR="/tmp/pqc-unified"

echo "[1/3] pqc-unified 소스 클론..."
rm -rf "$INSTALL_DIR"
git clone https://github.com/blocksec/pqc-unified "$INSTALL_DIR"

echo "[2/3] 빌드..."
cmake -S "$INSTALL_DIR" -B "$INSTALL_DIR/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$INSTALL_DIR/build" --parallel

echo "[3/3] 시스템 설치 (sudo 필요)..."
sudo cmake --install "$INSTALL_DIR/build"

echo "완료. cmake .. && make 으로 프로젝트를 빌드하세요."
