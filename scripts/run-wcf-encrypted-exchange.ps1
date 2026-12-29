param(
    [Parameter(Mandatory = $true)][string]$ExchangeId,
    [Parameter(Mandatory = $true)][string]$PayloadAuthSha256,
    [Parameter(Mandatory = $true)][string]$ResultEncLabel,
    [Parameter(Mandatory = $true)][string]$ResultMacLabel
)

$ErrorActionPreference = 'Stop'
$work = Join-Path $env:RUNNER_TEMP $ExchangeId
$resultRoot = Join-Path $env:RUNNER_TEMP ("wcf-results-" + $ExchangeId)
$ciphertextRoot = Join-Path $env:RUNNER_TEMP ("ciphertext-" + $ExchangeId)
Remove-Item $work, $resultRoot, $ciphertextRoot -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $work, $resultRoot, $ciphertextRoot, 'exchange' | Out-Null
$payloadRc = 255
$keyReady = $false

function Publish-EphemeralPublicKey {
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out (Join-Path $work 'private.pem')
    if ($LASTEXITCODE -ne 0) { throw 'RSA key generation failed' }
    openssl pkey -in (Join-Path $work 'private.pem') -pubout -out (Join-Path 'exchange' "$ExchangeId-public.pem")
    if ($LASTEXITCODE -ne 0) { throw 'Public-key generation failed' }
    $hash = (Get-FileHash -Algorithm SHA256 (Join-Path 'exchange' "$ExchangeId-public.pem")).Hash.ToLowerInvariant()
    "$hash  $ExchangeId-public.pem" | Set-Content (Join-Path 'exchange' "$ExchangeId-public.sha256")

    git config user.name 'Ephemeral WCF exchange'
    git config user.email '80965714+zerodaybugs@users.noreply.github.com'
    git add "exchange/$ExchangeId-public.pem" "exchange/$ExchangeId-public.sha256"
    git commit -m "ci: publish $ExchangeId public key"
    if ($LASTEXITCODE -ne 0) { throw 'Public-key commit failed' }

    for ($attempt = 1; $attempt -le 5; $attempt++) {
        git pull --rebase origin main
        if ($LASTEXITCODE -ne 0) { throw 'Public-key rebase failed' }
        git push origin HEAD:main
        if ($LASTEXITCODE -eq 0) { return }
        if ($attempt -eq 5) { throw 'Failed to publish public key' }
        Start-Sleep -Seconds 2
    }
}

function Receive-And-VerifyPayload {
    $urlPath = "exchange/$ExchangeId-payload-url.txt"
    $shaPath = "exchange/$ExchangeId-payload-channel.sha256"
    $found = $false
    for ($iteration = 0; $iteration -lt 360; $iteration++) {
        git fetch --quiet origin main
        git cat-file -e "origin/main:$urlPath" 2>$null
        $hasUrl = $LASTEXITCODE -eq 0
        git cat-file -e "origin/main:$shaPath" 2>$null
        $hasSha = $LASTEXITCODE -eq 0
        if ($hasUrl -and $hasSha) { $found = $true; break }
        Start-Sleep -Seconds 5
    }
    if (-not $found) { throw 'Ciphertext bundle URL timeout' }

    $bundleUrl = ((git show "origin/main:$urlPath") -join '').Trim()
    $expectedBundleHash = ((git show "origin/main:$shaPath") -join '').Trim().ToLowerInvariant()
    if ($bundleUrl -notmatch '^https://tmpfiles\.org/dl/') { throw 'Unexpected bundle host' }
    if ($expectedBundleHash -notmatch '^[0-9a-f]{64}$') { throw 'Invalid bundle digest' }

    $bundle = Join-Path $work 'payload-channel.zip'
    Invoke-WebRequest -UseBasicParsing -Uri $bundleUrl -OutFile $bundle -MaximumRedirection 5
    $actualBundleHash = (Get-FileHash -Algorithm SHA256 $bundle).Hash.ToLowerInvariant()
    if ($actualBundleHash -ne $expectedBundleHash) { throw "Ciphertext bundle digest mismatch: $actualBundleHash" }

    $channel = Join-Path $work 'channel'
    Expand-Archive -Path $bundle -DestinationPath $channel -Force
    $required = @('payload-key.enc.b64','payload.iv.b64','payload.enc','payload.hmac')
    foreach ($name in $required) {
        if (-not (Test-Path (Join-Path $channel $name))) { throw "Missing channel member: $name" }
    }
    $extra = @(Get-ChildItem $channel -File | Where-Object Name -notin $required)
    if ($extra.Count -ne 0) { throw 'Unexpected ciphertext bundle member' }

    [IO.File]::WriteAllBytes(
        (Join-Path $work 'key.enc'),
        [Convert]::FromBase64String((Get-Content -Raw (Join-Path $channel 'payload-key.enc.b64')).Trim()))
    openssl pkeyutl -decrypt -inkey (Join-Path $work 'private.pem') -in (Join-Path $work 'key.enc') -out (Join-Path $work 'key.bin') -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256
    if ($LASTEXITCODE -ne 0) { throw 'Master-key decryption failed' }
    [IO.File]::WriteAllBytes(
        (Join-Path $work 'iv.bin'),
        [Convert]::FromBase64String((Get-Content -Raw (Join-Path $channel 'payload.iv.b64')).Trim()))

    @'
import hashlib,hmac,os,pathlib
p=pathlib.Path(os.environ['WCF_EXCHANGE_WORK']); channel=p/'channel'
key=(p/'key.bin').read_bytes(); iv=(p/'iv.bin').read_bytes(); ciphertext=(channel/'payload.enc').read_bytes()
expected=(channel/'payload.hmac').read_text().strip().lower()
actual=hmac.new(key[32:],iv+ciphertext,hashlib.sha256).hexdigest()
if len(key)!=64 or not hmac.compare_digest(expected,actual): raise SystemExit('payload authentication failed')
(p/'aes.hex').write_text(key[:32].hex()); (p/'iv.hex').write_text(iv.hex())
'@ | python -
    if ($LASTEXITCODE -ne 0) { throw 'Payload HMAC verification failed' }

    openssl enc -d -aes-256-cbc -K (Get-Content -Raw (Join-Path $work 'aes.hex')) -iv (Get-Content -Raw (Join-Path $work 'iv.hex')) -in (Join-Path $channel 'payload.enc') -out (Join-Path $work 'payload.zip')
    if ($LASTEXITCODE -ne 0) { throw 'Payload decryption failed' }

    @'
import hashlib,os,pathlib,re,zipfile
work=pathlib.Path(os.environ['WCF_EXCHANGE_WORK']); root=work/'payload'; root.mkdir()
with zipfile.ZipFile(work/'payload.zip') as archive:
    infos=archive.infolist(); total=sum(item.file_size for item in infos)
    if len(infos)>1000 or total>70*1024*1024: raise SystemExit('payload limits exceeded')
    seen=set()
    for item in infos:
        name=item.filename; path=pathlib.PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or '\\' in name or name in seen: raise SystemExit(f'unsafe payload path: {name!r}')
        seen.add(name)
    archive.extractall(root)
if hashlib.sha256((root/'AUTH_TOKEN.bin').read_bytes()).hexdigest()!=os.environ['WCF_PAYLOAD_AUTH_SHA256']: raise SystemExit('payload authentication token mismatch')
pattern=re.compile(r'^([0-9a-f]{64})  (.+)$'); entries={}
manifest=root/'PAYLOAD_SHA256SUMS.txt'
for line in manifest.read_text(encoding='utf-8').splitlines():
    match=pattern.fullmatch(line)
    if not match: raise SystemExit(f'invalid manifest line: {line!r}')
    digest,name=match.groups(); path=pathlib.PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or name in entries: raise SystemExit(f'unsafe manifest path: {name!r}')
    entries[name]=digest
actual={path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file() and path!=manifest}
if set(entries)!=actual: raise SystemExit(f'manifest coverage mismatch: missing={sorted(actual-set(entries))}, extra={sorted(set(entries)-actual)}')
for name,digest in entries.items():
    if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest: raise SystemExit(f'digest mismatch: {name!r}')
'@ | python -
    if ($LASTEXITCODE -ne 0) { throw 'Payload extraction or manifest verification failed' }
    Remove-Item (Join-Path $work 'payload/AUTH_TOKEN.bin') -Force
    $script:keyReady = $true
}

function Encrypt-Results {
    if (-not $script:keyReady) { return }
    if (-not (Test-Path $resultRoot)) { New-Item -ItemType Directory -Force -Path $resultRoot | Out-Null }
    if (-not (Get-ChildItem $resultRoot -Force -ErrorAction SilentlyContinue)) { 'NO_RESULT_FILES' | Set-Content (Join-Path $resultRoot 'transport-failure.txt') }

    Compress-Archive -Path (Join-Path $resultRoot '*') -DestinationPath (Join-Path $work 'results.zip') -Force
    $iv = New-Object byte[] 16
    [Security.Cryptography.RandomNumberGenerator]::Fill($iv)
    [IO.File]::WriteAllBytes((Join-Path $work 'out.iv'), $iv)
    $env:WCF_RESULT_ENC_LABEL = $ResultEncLabel
    $env:WCF_RESULT_MAC_LABEL = $ResultMacLabel
    @'
import hashlib,hmac,os,pathlib
p=pathlib.Path(os.environ['WCF_EXCHANGE_WORK']); key=(p/'key.bin').read_bytes()
(p/'out.aes').write_text(hmac.new(key,os.environ['WCF_RESULT_ENC_LABEL'].encode(),hashlib.sha256).hexdigest())
(p/'out.mac').write_bytes(hmac.new(key,os.environ['WCF_RESULT_MAC_LABEL'].encode(),hashlib.sha256).digest())
(p/'out.ivhex').write_text((p/'out.iv').read_bytes().hex())
'@ | python -
    if ($LASTEXITCODE -ne 0) { throw 'Result-key derivation failed' }

    openssl enc -aes-256-cbc -K (Get-Content -Raw (Join-Path $work 'out.aes')) -iv (Get-Content -Raw (Join-Path $work 'out.ivhex')) -in (Join-Path $work 'results.zip') -out (Join-Path $ciphertextRoot 'results.enc')
    if ($LASTEXITCODE -ne 0) { throw 'Result encryption failed' }

    @'
import base64,hashlib,hmac,os,pathlib
p=pathlib.Path(os.environ['WCF_EXCHANGE_WORK']); out=pathlib.Path(os.environ['WCF_CIPHERTEXT_ROOT'])
iv=(p/'out.iv').read_bytes(); ciphertext=(out/'results.enc').read_bytes(); key=(p/'out.mac').read_bytes()
(out/'results.hmac').write_text(hmac.new(key,iv+ciphertext,hashlib.sha256).hexdigest()+'\n')
(out/'results.iv.b64').write_text(base64.b64encode(iv).decode()+'\n')
'@ | python -
    if ($LASTEXITCODE -ne 0) { throw 'Result HMAC creation failed' }

    Get-ChildItem $ciphertextRoot -File | Sort-Object Name | Get-FileHash -Algorithm SHA256 | ForEach-Object {
        "$($_.Hash.ToLowerInvariant())  $($_.Path | Split-Path -Leaf)"
    } | Set-Content (Join-Path $ciphertextRoot 'SHA256SUMS.txt')
}

$env:WCF_EXCHANGE_WORK = $work
$env:WCF_PAYLOAD_AUTH_SHA256 = $PayloadAuthSha256
$env:WCF_CIPHERTEXT_ROOT = $ciphertextRoot

try {
    Publish-EphemeralPublicKey
    Receive-And-VerifyPayload

    $ErrorActionPreference = 'Continue'
    & pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $work 'payload/run-matrix.ps1') -ResultRoot $resultRoot *> (Join-Path $resultRoot 'runner.log')
    $payloadRc = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "$payloadRc" | Set-Content (Join-Path $resultRoot 'PAYLOAD_EXIT_CODE.txt')
}
catch {
    $_ | Out-String | Set-Content (Join-Path $resultRoot 'exchange-fatal-error.txt')
    $payloadRc = 255
}
finally {
    try { Encrypt-Results } catch { $_ | Out-String | Set-Content (Join-Path $env:RUNNER_TEMP ("$ExchangeId-encryption-error.txt")); throw }
    "payload_rc=$payloadRc" | Out-File -FilePath $env:GITHUB_OUTPUT -Append
    "ciphertext_root=$ciphertextRoot" | Out-File -FilePath $env:GITHUB_OUTPUT -Append
    Remove-Item $resultRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
