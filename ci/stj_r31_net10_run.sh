#!/usr/bin/env bash
set -Eeuo pipefail

SDK=10.0.405
RUNTIME=10.0.16
TFM=net10.0
RELEASE_COMMIT=e90aefe1c96f1632dd6892fb72fc179ef60d64a6
STOCK_SHA256=023505668d941d292d6cbdb1eacb6bea92948f2b29046dfcc6ee39a7239265bb
V11_PATCH_SHA256=c2d28b339000c7591c49862e25b161af2691b9bb63525df542a8abf3e596c9e2
OLD_WORKFLOW=.github/workflows/stj-r26-independent-source-fix.yml
HELPER=ci/stj_r30_net10_helper.py
EXTRACTOR=ci/extract_named_workflow_run.py
BASE="$RUNNER_TEMP/stj-r31"
EVIDENCE="$BASE/evidence"
SRC="$BASE/runtime-src"

rm -rf "$BASE"
python3 "$EXTRACTOR" "$OLD_WORKFLOW" "Reconstruct manifest-bound canonical harness and patch" "$RUNNER_TEMP/stj-r31-reconstruct.sh"
bash "$RUNNER_TEMP/stj-r31-reconstruct.sh"
test "$(sha256sum "$RUNNER_TEMP/stj-r26/fix.patch" | awk '{print $1}')" = "$V11_PATCH_SHA256"
mv "$RUNNER_TEMP/stj-r26" "$BASE"
cp "$HELPER" "$EVIDENCE/stj_r30_net10_helper.py"
cp "$EXTRACTOR" "$EVIDENCE/extract_named_workflow_run.py"
sha256sum "$EVIDENCE/stj_r30_net10_helper.py" "$EVIDENCE/extract_named_workflow_run.py" > "$EVIDENCE/ci_helpers.sha256"

dotnet --list-sdks | tee "$EVIDENCE/dotnet-list-sdks.txt"
dotnet --list-runtimes | tee "$EVIDENCE/dotnet-list-runtimes.txt"
DOTNET_ROOT_REAL="$(dirname "$(readlink -f "$(command -v dotnet)")")"
SHIPPING_DLL="$DOTNET_ROOT_REAL/shared/Microsoft.NETCore.App/$RUNTIME/System.Text.Json.dll"
test -f "$SHIPPING_DLL"
echo "$STOCK_SHA256  $SHIPPING_DLL" | sha256sum -c -

cd "$BASE/harness"
printf '{"sdk":{"version":"%s","rollForward":"disable"}}\n' "$SDK" > global.json
dotnet restore StjCrossContract.csproj -p:HarnessTargetFramework=$TFM --nologo
dotnet build StjCrossContract.csproj -c Release -p:HarnessTargetFramework=$TFM --no-restore --nologo
for n in 1 2 3; do
  HARNESS_SDK="$SDK" dotnet "bin/Release/$TFM/StjCrossContract.dll" | tee "$EVIDENCE/stock-net10-run${n}.log"
done
python3 "$GITHUB_WORKSPACE/$HELPER" verify --evidence-dir "$EVIDENCE" --prefix stock-net10-run --count 3 --mode vulnerable --runtime "$RUNTIME" --sdk "$SDK" --assembly-hash "$STOCK_SHA256"

cd "$GITHUB_WORKSPACE"
git clone --filter=blob:none --no-checkout https://github.com/dotnet/runtime "$SRC"
git -C "$SRC" fetch --depth 1 origin "$RELEASE_COMMIT"
git -C "$SRC" checkout --detach FETCH_HEAD
test "$(git -C "$SRC" rev-parse HEAD)" = "$RELEASE_COMMIT"
cat > "$BASE/modified-source-files.txt" <<'EOF'
src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Collection/JsonCollectionConverter.cs
src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Collection/JsonDictionaryConverter.cs
src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Object/ObjectDefaultConverter.cs
src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Object/ObjectWithParameterizedConstructorConverter.cs
src/libraries/System.Text.Json/src/System/Text/Json/Serialization/JsonSerializer.Read.HandleMetadata.cs
EOF
(
  cd "$SRC"
  while IFS= read -r path; do sha256sum "$path"; done < "$BASE/modified-source-files.txt"
) > "$EVIDENCE/source-baseline-sha256.txt"
python3 "$HELPER" transform --source-root "$SRC" --evidence-dir "$EVIDENCE" --old-patch "$BASE/fix.patch" | tee "$EVIDENCE/transform-receipt.json"
PATCH_SHA256="$(awk '{print $1}' "$EVIDENCE/net10-patch.sha256")"
APPLIED_PATCH="$EVIDENCE/target-contract-reference-validation-v10.patch"

cd "$SRC"
./build.sh -projects "$SRC/src/libraries/System.Text.Json/src/System.Text.Json.csproj" -c Release 2>&1 | tee "$EVIDENCE/source-fixed-build.log"
FIXED_DLL="$SRC/artifacts/bin/System.Text.Json/Release/$TFM/System.Text.Json.dll"
test -f "$FIXED_DLL"
FIXED_SHA256="$(sha256sum "$FIXED_DLL" | awk '{print $1}')"
test "$FIXED_SHA256" != "$STOCK_SHA256"
printf '%s  System.Text.Json.net10.source-fixed.cleanroom.dll\n' "$FIXED_SHA256" | tee "$EVIDENCE/source-fixed-dll.sha256"

RUNTIME_ROOT="$BASE/runtime-root"
mkdir -p "$RUNTIME_ROOT"
cp -a "$DOTNET_ROOT_REAL/dotnet" "$DOTNET_ROOT_REAL/host" "$DOTNET_ROOT_REAL/shared" "$RUNTIME_ROOT/"
cp "$FIXED_DLL" "$RUNTIME_ROOT/shared/Microsoft.NETCore.App/$RUNTIME/System.Text.Json.dll"
test "$(sha256sum "$RUNTIME_ROOT/shared/Microsoft.NETCore.App/$RUNTIME/System.Text.Json.dll" | awk '{print $1}')" = "$FIXED_SHA256"
for n in 1 2 3; do
  DOTNET_ROOT="$RUNTIME_ROOT" EXPECT_FIXED=1 HARNESS_SDK="$SDK" "$RUNTIME_ROOT/dotnet" "$BASE/harness/bin/Release/$TFM/StjCrossContract.dll" | tee "$EVIDENCE/fixed-net10-run${n}.log"
done
python3 "$GITHUB_WORKSPACE/$HELPER" verify --evidence-dir "$EVIDENCE" --prefix fixed-net10-run --count 3 --mode source-fixed --runtime "$RUNTIME" --sdk "$SDK" --assembly-hash "$FIXED_SHA256"

cd "$SRC"
git apply -R "$APPLIED_PATCH"
git diff --check
git diff --exit-code
while IFS= read -r line; do
  expected="${line%% *}"
  path="${line#*  }"
  actual="$(sha256sum "$path" | awk '{print $1}')"
  test "$actual" = "$expected"
done < "$EVIDENCE/source-baseline-sha256.txt"
git status --porcelain --untracked-files=no > "$EVIDENCE/source-clean-after-revert.txt"
test ! -s "$EVIDENCE/source-clean-after-revert.txt"
rm -rf artifacts/bin/System.Text.Json artifacts/obj/System.Text.Json
./build.sh -projects "$SRC/src/libraries/System.Text.Json/src/System.Text.Json.csproj" -c Release 2>&1 | tee "$EVIDENCE/source-revert-build.log"
REVERT_DLL="$SRC/artifacts/bin/System.Text.Json/Release/$TFM/System.Text.Json.dll"
test -f "$REVERT_DLL"
REVERT_SHA256="$(sha256sum "$REVERT_DLL" | awk '{print $1}')"
test "$REVERT_SHA256" != "$FIXED_SHA256"
printf '%s  System.Text.Json.net10.exact-source-revert.cleanroom.dll\n' "$REVERT_SHA256" | tee "$EVIDENCE/source-revert-dll.sha256"
cp "$REVERT_DLL" "$RUNTIME_ROOT/shared/Microsoft.NETCore.App/$RUNTIME/System.Text.Json.dll"
for n in 1 2 3; do
  DOTNET_ROOT="$RUNTIME_ROOT" HARNESS_SDK="$SDK" "$RUNTIME_ROOT/dotnet" "$BASE/harness/bin/Release/$TFM/StjCrossContract.dll" | tee "$EVIDENCE/revert-net10-run${n}.log"
done
python3 "$GITHUB_WORKSPACE/$HELPER" verify --evidence-dir "$EVIDENCE" --prefix revert-net10-run --count 3 --mode vulnerable --runtime "$RUNTIME" --sdk "$SDK" --assembly-hash "$REVERT_SHA256"

python3 "$GITHUB_WORKSPACE/$HELPER" final --evidence-dir "$EVIDENCE" --sdk "$SDK" --runtime "$RUNTIME" --release-commit "$RELEASE_COMMIT" --stock-hash "$STOCK_SHA256" --patch-hash "$PATCH_SHA256" --fixed-hash "$FIXED_SHA256" --revert-hash "$REVERT_SHA256"
cd "$EVIDENCE"
sha256sum * > R31_EVIDENCE_SHA256SUMS.txt
printf 'R31_NET10_END_TO_END=PASS\n'
