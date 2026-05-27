#!/usr/bin/env bash
# Argus RedTeam — C/C++ PQC 라이브러리 설치 스크립트
set -e

echo "[1/3] pqc-unified 소스 클론..."
git clone https://github.com/blocksec/pqc-unified /tmp/pqc-unified

echo "[2/3] 빌드..."
cmake -S /tmp/pqc-unified -B /tmp/pqc-unified/build -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/pqc-unified/build --parallel

echo "[3/3] 시스템 설치 (sudo 필요)..."
sudo cmake --install /tmp/pqc-unified/build

echo "완료. cmake .. && make 으로 프로젝트를 빌드하세요."
