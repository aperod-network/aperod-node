#!/usr/bin/env bash
# Aperod Mainnet One-Command Validator Installer
# Fail-closed flow:
#   0. Verifies confirmed wallet balance >= 100,000 APRO before touching the system
#      (uses POSIX tools + curl only; does not require python3 prior to step 1).
#   1. Installs Go 1.26.11, downloads & verifies the signed Mainnet release bundle (4,499,842),
#      generates validator.key (0600), configures local API key & systemd service aperod-node.
#   2. Waits for local node readiness, then asks via /dev/tty (curl | sudo bash safe) for
#      explicit Yes / No confirmation to lock 100,000 APRO stake:
#      - No:  completely removes the service, install dir, configs, binaries and temp files.
#      - Yes: submits v4 stake via `aperod validator stake-v4` using --validator-key-file
#             and APEROD_API_KEY (never passing private keys on CLI), polls until on-chain
#             confirmation, and notifies admin only after verified lock.
set -euo pipefail

LANG_CODE="en"
REWARD_ADDRESS=""
VALIDATOR_ALIAS=""
INSTALL_DIR="/opt/aperod-mainnet"
BIN_DIR="/usr/local/bin"
ETC_DIR="/etc/aperod"
SYSTEMD_DIR="/etc/systemd/system"
RELEASE_BASE_URL="https://explorer.aperod.com/mainnet-release"
APPLY_API_URL="https://api.aperod.com/api/validators/apply"
CONFIRM_STAKE_API_URL="https://api.aperod.com/api/validators/confirm-stake"
BALANCE_API_URL="https://api.aperod.com/api/v1/wallet/balance"
STAKE_NODE_URL="http://127.0.0.1:8545"
STAKE_API_KEY="${APEROD_API_KEY:-}"
STAKE_KEYSTORE=""
STAKE_GENESIS_HASH=""
STAKE_UTXO_TXHASH=""
STAKE_UTXO_IDX="0"
STAKE_AMOUNT_NAPR="10000000000000"
CONFIRM_STAKE_CHOICE=""
NODE_READY_TIMEOUT_SEC="120"
CONFIRM_POLL_INTERVAL_SEC="3"
CONFIRM_POLL_MAX_ATTEMPTS="20"
RELAY_TLS_FINGERPRINT="9ed7d6c10e6f21d2bf3f125e42eee1b76687b789bade4c70057f855cf702d11e"
MIN_STAKE_APRO=100000
MIN_STAKE_BASE="10000000000000"
RELEASE_ARCHIVE="aperod-mainnet-4499842.tar.gz"
RELEASE_ARCHIVE_SHA256="554680e99cce59462300140b71c6b52a44ef007d03511328ea8828d1940ca95a"
SOURCE_COMMIT="e95efb9f9f25b339899aac8232ccc5719a4f9e9d"
AUTHORITY_FORK_SHA256="eba603fc797e2b6a6b7a8b951b689870e0be32de2eceb4257d22eba29176fa55"
AVM_ACTIVATION_HEIGHT="1850000"
GO_VERSION="1.26.11"
GO_SHA256="9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec"
SKIP_ROOT_CHECK="${APEROD_INSTALL_SKIP_ROOT_CHECK:-0}"
TEST_MODE="${APEROD_INSTALL_TEST_MODE:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --lang)
      LANG_CODE="${2:-en}"
      shift 2
      ;;
    --reward-address)
      REWARD_ADDRESS="${2:-}"
      shift 2
      ;;
    --alias)
      VALIDATOR_ALIAS="${2:-}"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="${2:-/opt/aperod-mainnet}"
      shift 2
      ;;
    --bin-dir)
      BIN_DIR="${2:-/usr/local/bin}"
      shift 2
      ;;
    --etc-dir)
      ETC_DIR="${2:-/etc/aperod}"
      shift 2
      ;;
    --systemd-dir)
      SYSTEMD_DIR="${2:-/etc/systemd/system}"
      shift 2
      ;;
    --release-url)
      RELEASE_BASE_URL="${2:-https://explorer.aperod.com/mainnet-release}"
      shift 2
      ;;
    --balance-api-url)
      BALANCE_API_URL="${2:-https://api.aperod.com/api/v1/wallet/balance}"
      shift 2
      ;;
    --apply-api-url)
      APPLY_API_URL="${2:-https://api.aperod.com/api/validators/apply}"
      shift 2
      ;;
    --confirm-stake-api-url)
      CONFIRM_STAKE_API_URL="${2:-https://api.aperod.com/api/validators/confirm-stake}"
      shift 2
      ;;
    --stake-node-url)
      STAKE_NODE_URL="${2:-http://127.0.0.1:8545}"
      shift 2
      ;;
    --stake-api-key)
      STAKE_API_KEY="${2:-}"
      shift 2
      ;;
    --stake-keystore)
      STAKE_KEYSTORE="${2:-}"
      shift 2
      ;;
    --genesis-hash)
      STAKE_GENESIS_HASH="${2:-}"
      shift 2
      ;;
    --stake-utxo-txhash)
      STAKE_UTXO_TXHASH="${2:-}"
      shift 2
      ;;
    --stake-utxo-idx)
      STAKE_UTXO_IDX="${2:-0}"
      shift 2
      ;;
    --stake-amount-napr)
      STAKE_AMOUNT_NAPR="${2:-10000000000000}"
      shift 2
      ;;
    --confirm-stake)
      CONFIRM_STAKE_CHOICE="${2:-}"
      shift 2
      ;;
    --node-ready-timeout)
      NODE_READY_TIMEOUT_SEC="${2:-120}"
      shift 2
      ;;
    --confirm-poll-interval)
      CONFIRM_POLL_INTERVAL_SEC="${2:-3}"
      shift 2
      ;;
    --confirm-poll-attempts)
      CONFIRM_POLL_MAX_ATTEMPTS="${2:-20}"
      shift 2
      ;;
    --relay-fingerprint)
      RELAY_TLS_FINGERPRINT="${2:-$RELAY_TLS_FINGERPRINT}"
      shift 2
      ;;
    --overwrite)
      shift 1
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: install-mainnet-validator.sh --reward-address apro... [options]
  --lang en|ru|zh|tr|es|de|fr|uk
  --reward-address apro...         APRO wallet address holding >= 100,000 APRO (required)
  --alias name                     Optional validator alias
  --install-dir /opt/aperod-mainnet
  --stake-keystore <path>          Local encrypted Mainnet CLI wallet keystore for stake-v4
  --stake-utxo-txhash <64-hex>     Owned payment output txhash (>= 100,000 APRO)
  --stake-utxo-idx <n>             Owned payment output index (default 0)
  --stake-amount-napr <int>        Stake output amount in nAPRO (default 10000000000000)
  --genesis-hash <64-hex>          Optional trusted genesis hash (auto-read from local node)
  --confirm-stake yes|wallet|no    Non-interactive stake confirmation choice (wallet = confirm in Telegram or Native Wallet)
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

LANG_CODE="$(printf '%s' "$LANG_CODE" | tr '[:upper:]' '[:lower:]')"

msg() {
  local key="$1"
  case "${LANG_CODE}:${key}" in
    ru:need_root)        echo "Запустите установщик от root (через sudo bash)." ;;
    ru:need_addr)        echo "Введите APRO-адрес кошелька (на счёте должно быть минимум 100 000 APRO): " ;;
    ru:step_bal)         echo "[0/8] Проверка баланса счёта (требуется минимум 100 000 APRO)..." ;;
    ru:step_deps)        echo "[1/8] Установка системных пакетов и Go ${GO_VERSION}..." ;;
    ru:step_stop)        echo "[2/8] Остановка существующего aperod-node и резервное копирование ключа (если есть)..." ;;
    ru:step_dl)          echo "[3/8] Скачивание подписанного Mainnet release-пакета (12.4 ГБ) и проверка SHA-256..." ;;
    ru:step_sha)         echo "      Проверка SHA-256 архива (~1–2 мин), пожалуйста подождите..." ;;
    ru:step_extract)     echo "[4/8] Распаковка архива (~20 ГБ, обычно 3–6 мин) — не прерывайте..." ;;
    ru:step_vfy)         echo "[5/8] Криптографическая проверка пакета release-preflight (~2–5 мин) — не прерывайте..." ;;
    ru:step_inst)        echo "[6/8] Установка бинарников и перезапись данных Mainnet в ${INSTALL_DIR}..." ;;
    ru:step_addr)        echo "[7/8] Настройка APRO-адреса, генерация validator.key и конфигурации узла..." ;;
    ru:step_svc)         echo "[8/8] Настройка, запуск systemd-сервиса aperod-node и подготовка P2P TLS fingerprint..." ;;
    ru:wait_tick)        echo "      ... работает, пожалуйста подождите" ;;
    ru:wait_node)        echo "      Ожидание готовности локального RPC-узла (${STAKE_NODE_URL})..." ;;
    ru:wait_node_fail)   echo "ОШИБКА: локальный узел не стал готов за ${NODE_READY_TIMEOUT_SEC} с." ;;
    ru:bal_ok)           echo "      Баланс подтверждён (>= 100 000 APRO). Продолжаем установку." ;;
    ru:bal_low)          echo "ОШИБКА: установка не может быть продолжена — на счёте недостаточно средств (требуется минимум 100 000 APRO)." ;;
    ru:bal_err)          echo "ОШИБКА: установка не может быть продолжена — не удалось подтвердить баланс >= 100 000 APRO." ;;
    ru:stake_title)      echo "=== ПОДТВЕРЖДЕНИЕ ВНЕСЕНИЯ СТЕЙКА 100 000 APRO ===" ;;
    ru:stake_opt_yes)    echo "  [1] Да  — внести и заблокировать стейк 100 000 APRO (через локальный keystore)" ;;
    ru:stake_opt_no)     echo "  [2] Нет — отменить и полностью удалить всю установку" ;;
    ru:stake_opt_wallet) echo "  [3] Кошелёк — подтвердить перевод стейка в Telegram-кошельке или нативном кошельке" ;;
    ru:stake_prompt)     echo "Подтвердить внесение стейка 100 000 APRO? [Да/Нет/Кошелёк (1/2/3)]: " ;;
    ru:wallet_confirm_banner) echo "=== ТРЕБУЕТСЯ ПОДТВЕРЖДЕНИЕ СТЕЙКА В КОШЕЛЬКЕ ===" ;;
    ru:wallet_confirm_notice) echo "Для запуска валидаторской ноды необходимо зайти в Telegram-кошелёк или нативный кошелёк и подтвердить перевод стейка." ;;
    ru:wallet_confirm_details) echo "В кошельке отобразятся условия: минимум 100 000 APRO; денежные штрафы V2 в Mainnet пока не активированы; задержка вывода — 7 дней." ;;
    ru:apply_failed)     echo "ОШИБКА: не удалось зарегистрировать заявку валидатора на API (HTTP != 2xx/409). Повторите попытку позже." ;;
    ru:stake_declined)   echo "Внесение стейка отклонено. Удаляем все установленные файлы и сервис..." ;;
    ru:rollback_done)    echo "Установка полностью удалена. Сервер очищен." ;;
    ru:stake_ks_ask)     echo "Введите путь к локальному зашифрованному файлу кошелька (keystore): " ;;
    ru:stake_utxo_ask)   echo "Введите 64-символьный txhash UTXO с суммой >= 100 000 APRO для блокировки стейка: " ;;
    ru:stake_locking)    echo "Выполняется блокировка стейка on-chain (aperod validator stake-v4)..." ;;
    ru:stake_waiting)    echo "Ожидание подтверждения транзакции стейка в блоке..." ;;
    ru:stake_locked)     echo "Стейк 100 000 APRO успешно заблокирован on-chain. Уведомление администратору отправлено." ;;
    ru:stake_failed)     echo "ОШИБКА: не удалось заблокировать стейк on-chain. Уведомление администратору НЕ отправлено." ;;
    ru:done)             echo "=== УСТАНОВКА И АКТИВАЦИЯ ВАЛИДАТОРА APEROD MAINNET ЗАВЕРШЕНЫ ===" ;;
    ru:key_backed)       echo "Существующий validator.key сохранён в резервную копию:" ;;
    ru:fp_label)         echo "Ваш P2P TLS fingerprint:" ;;
    ru:cmds_title)       echo "Полезные команды проверки сети и баланса:" ;;

    zh:need_root)        echo "请使用 root 权限运行安装脚本（sudo bash）。" ;;
    zh:need_addr)        echo "请输入 APRO 钱包地址（账户余额需至少 100,000 APRO）：" ;;
    zh:step_bal)         echo "[0/8] 正在检查账户余额（至少需要 100,000 APRO）..." ;;
    zh:step_deps)        echo "[1/8] 安装系统依赖和 Go ${GO_VERSION}..." ;;
    zh:step_stop)        echo "[2/8] 停止现有 aperod-node 服务并备份已有密钥..." ;;
    zh:step_dl)          echo "[3/8] 下载已签名的主网引导包（12.4 GB）并校验 SHA-256..." ;;
    zh:step_sha)         echo "      正在校验压缩包 SHA-256（约 1–2 分钟），请稍候..." ;;
    zh:step_extract)     echo "[4/8] 正在解压约 20 GB 数据（约 3–6 分钟），请勿中断..." ;;
    zh:step_vfy)         echo "[5/8] 正在执行 release-preflight 加密校验（约 2–5 分钟），请勿中断..." ;;
    zh:step_inst)        echo "[6/8] 安装二进制文件并覆盖写入主网数据至 ${INSTALL_DIR}..." ;;
    zh:step_addr)        echo "[7/8] 配置 APRO 奖励地址、生成 validator.key 与节点配置..." ;;
    zh:step_svc)         echo "[8/8] 配置并启动 aperod-node 服务，准备 P2P TLS 指纹..." ;;
    zh:wait_tick)        echo "      ... 正在运行，请稍候" ;;
    zh:wait_node)        echo "      正在等待本地 RPC 节点就绪（${STAKE_NODE_URL}）..." ;;
    zh:wait_node_fail)   echo "错误：本地节点在 ${NODE_READY_TIMEOUT_SEC} 秒内未就绪。" ;;
    zh:bal_ok)           echo "      余额已验证（>= 100,000 APRO），继续安装。" ;;
    zh:bal_low)          echo "错误：安装无法继续——账户余额不足（至少需要 100,000 APRO）。" ;;
    zh:bal_err)          echo "错误：安装无法继续——无法确认账户余额 >= 100,000 APRO。" ;;
    zh:stake_title)      echo "=== 确认质押锁定 100,000 APRO ===" ;;
    zh:stake_opt_yes)    echo "  [1] 是 (Yes) — 质押并锁定 100,000 APRO（通过本地 keystore）" ;;
    zh:stake_opt_no)     echo "  [2] 否 (No)  — 取消并彻底删除所有已安装内容" ;;
    zh:stake_opt_wallet) echo "  [3] 钱包 (Wallet) — 在 Telegram 钱包或原生钱包中确认质押转账" ;;
    zh:stake_prompt)     echo "确认质押 100,000 APRO？[Yes/No/Wallet (1/2/3)]: " ;;
    zh:wallet_confirm_banner) echo "=== 请在钱包中确认质押转账 ===" ;;
    zh:wallet_confirm_notice) echo "要启动验证节点，请打开 Telegram 钱包或原生钱包并确认质押转账。" ;;
    zh:wallet_confirm_details) echo "钱包将显示条件：最低 100,000 APRO；Mainnet 尚未启用 V2 货币惩罚；提取延迟为 7 天。" ;;
    zh:stake_declined)   echo "已取消质押。正在删除所有已安装的文件和服务..." ;;
    zh:rollback_done)    echo "已彻底删除本次安装。" ;;
    zh:stake_ks_ask)     echo "请输入本地加密钱包 keystore 文件路径：" ;;
    zh:stake_utxo_ask)   echo "请输入用于质押锁定的 64 位十六进制 UTXO txhash（>= 100,000 APRO）：" ;;
    zh:stake_locking)    echo "正在通过 aperod validator stake-v4 链上锁定质押..." ;;
    zh:stake_waiting)    echo "正在等待质押交易打包确认..." ;;
    zh:stake_locked)     echo "已成功在链上锁定 100,000 APRO 质押，并已通知管理员。" ;;
    zh:stake_failed)     echo "错误：链上质押锁定失败，未向管理员发送通知。" ;;
    zh:done)             echo "=== APEROD 主网验证节点安装与质押完成 ===" ;;
    zh:key_backed)       echo "已备份现有 validator.key：" ;;
    zh:fp_label)         echo "您的 P2P TLS 指纹：" ;;
    zh:cmds_title)       echo "网络状态与余额查询命令：" ;;

    tr:need_root)        echo "Kurulumu root olarak (sudo bash ile) çalıştırın." ;;
    tr:need_addr)        echo "APRO cüzdan adresini girin (en az 100.000 APRO bulunmalıdır): " ;;
    tr:step_bal)         echo "[0/8] Hesap bakiyesi kontrol ediliyor (en az 100.000 APRO gerekli)..." ;;
    tr:step_deps)        echo "[1/8] Sistem paketleri ve Go ${GO_VERSION} kuruluyor..." ;;
    tr:step_stop)        echo "[2/8] Mevcut aperod-node durduruluyor ve varsa anahtar yedekleniyor..." ;;
    tr:step_dl)          echo "[3/8] İmzalı Mainnet paketi (12.4 GB) indiriliyor ve SHA-256 doğrulanıyor..." ;;
    tr:step_sha)         echo "      Arşiv SHA-256 doğrulanıyor (~1–2 dk), lütfen bekleyin..." ;;
    tr:step_extract)     echo "[4/8] Arşiv açılıyor (~20 GB, ~3–6 dk) — işlemi kesmeyin..." ;;
    tr:step_vfy)         echo "[5/8] release-preflight kriptografik doğrulaması (~2–5 dk) — bekleyin..." ;;
    tr:step_inst)        echo "[6/8] İkili dosyalar kuruluyor ve ${INSTALL_DIR} üzerine yazılıyor..." ;;
    tr:step_addr)        echo "[7/8] APRO adresi, validator.key ve düğüm yapılandırması hazırlanıyor..." ;;
    tr:step_svc)         echo "[8/8] aperod-node servisi başlatılıyor ve P2P TLS parmak izi hazırlanıyor..." ;;
    tr:wait_tick)        echo "      ... çalışıyor, lütfen bekleyin" ;;
    tr:wait_node)        echo "      Yerel RPC düğümünün hazır olması bekleniyor (${STAKE_NODE_URL})..." ;;
    tr:wait_node_fail)   echo "HATA: Yerel düğüm ${NODE_READY_TIMEOUT_SEC} sn içinde hazır olmadı." ;;
    tr:bal_ok)           echo "      Bakiye doğrulandı (>= 100.000 APRO). Kuruluma devam ediliyor." ;;
    tr:bal_low)          echo "HATA: Kurulum devam edemiyor — hesapta yeterli bakiye yok (en az 100.000 APRO gerekli)." ;;
    tr:bal_err)          echo "HATA: Kurulum devam edemiyor — bakiye >= 100.000 APRO doğrulanamadı." ;;
    tr:stake_title)      echo "=== 100.000 APRO STAKE KİLİTLEME ONAYI ===" ;;
    tr:stake_opt_yes)    echo "  [1] Evet (Yes) — 100.000 APRO stake yatır ve kilitle (yerel keystore)" ;;
    tr:stake_opt_no)     echo "  [2] Hayır (No) — iptal et ve tüm kurulumu kaldır" ;;
    tr:stake_opt_wallet) echo "  [3] Cüzdan (Wallet) — stake transferini Telegram veya Yerel Cüzdanda onayla" ;;
    tr:stake_prompt)     echo "100.000 APRO stake yatırmayı onaylıyor musunuz? [Yes/No/Wallet (1/2/3)]: " ;;
    tr:wallet_confirm_banner) echo "=== CÜZDANDA STAKE ONAYI GEREKLİ ===" ;;
    tr:wallet_confirm_notice) echo "Doğrulayıcı düğümünü başlatmak için Telegram Cüzdanı veya Yerel Cüzdanı açıp stake transferini onaylamanız gerekir." ;;
    tr:wallet_confirm_details) echo "Cüzdanda koşullar gösterilir: en az 100.000 APRO; Mainnet V2 parasal cezaları henüz etkin değil; çekimde 7 günlük gecikme." ;;
    tr:stake_declined)   echo "Stake reddedildi. Kurulan tüm dosyalar ve servis kaldırılıyor..." ;;
    tr:rollback_done)    echo "Kurulum tamamen kaldırıldı." ;;
    tr:stake_ks_ask)     echo "Yerel şifreli cüzdan keystore dosya yolunu girin: " ;;
    tr:stake_utxo_ask)   echo "Stake kilitleme için 64 karakterlik UTXO txhash girin (>= 100.000 APRO): " ;;
    tr:stake_locking)    echo "aperod validator stake-v4 ile zincir üzerinde stake kilitleniyor..." ;;
    tr:stake_waiting)    echo "Stake işleminin blokta onaylanması bekleniyor..." ;;
    tr:stake_locked)     echo "100.000 APRO stake kilitlendi. Yönetici bilgilendirildi." ;;
    tr:stake_failed)     echo "HATA: Zincir üzerinde stake kilitlenemedi. Yöneticiye bildirim gönderilmedi." ;;
    tr:done)             echo "=== APEROD MAINNET DOĞRULAYICI KURULUMU TAMAMLANDI ===" ;;
    tr:key_backed)       echo "Mevcut validator.key yedeklendi:" ;;
    tr:fp_label)         echo "P2P TLS parmak iziniz:" ;;
    tr:cmds_title)       echo "Ağ ve bakiye kontrol komutları:" ;;

    es:need_root)        echo "Ejecute el instalador como root (sudo bash)." ;;
    es:need_addr)        echo "Introduzca su dirección APRO (debe tener al menos 100 000 APRO): " ;;
    es:step_bal)         echo "[0/8] Comprobando saldo de la cuenta (mínimo 100 000 APRO)..." ;;
    es:step_deps)        echo "[1/8] Instalando paquetes del sistema y Go ${GO_VERSION}..." ;;
    es:step_stop)        echo "[2/8] Deteniendo aperod-node existente y respaldando clave si existe..." ;;
    es:step_dl)          echo "[3/8] Descargando paquete firmado de Mainnet (12.4 GB) y verificando SHA-256..." ;;
    es:step_sha)         echo "      Verificando SHA-256 del archivo (~1–2 min), espere..." ;;
    es:step_extract)     echo "[4/8] Extrayendo ~20 GB (3–6 min) — no interrumpa..." ;;
    es:step_vfy)         echo "[5/8] Verificación criptográfica release-preflight (~2–5 min) — espere..." ;;
    es:step_inst)        echo "[6/8] Instalando binarios y sobrescribiendo datos en ${INSTALL_DIR}..." ;;
    es:step_addr)        echo "[7/8] Configurando dirección APRO, generando validator.key y configuración..." ;;
    es:step_svc)         echo "[8/8] Configurando e iniciando aperod-node y preparando huella P2P TLS..." ;;
    es:wait_tick)        echo "      ... en progreso, por favor espere" ;;
    es:wait_node)        echo "      Esperando a que el nodo RPC local esté listo (${STAKE_NODE_URL})..." ;;
    es:wait_node_fail)   echo "ERROR: el nodo local no estuvo listo en ${NODE_READY_TIMEOUT_SEC} s." ;;
    es:bal_ok)           echo "      Saldo confirmado (>= 100 000 APRO). Continuando instalación." ;;
    es:bal_low)          echo "ERROR: la instalación no puede continuar — fondos insuficientes en la cuenta (se requieren al menos 100 000 APRO)." ;;
    es:bal_err)          echo "ERROR: la instalación no puede continuar — no se pudo confirmar saldo >= 100 000 APRO." ;;
    es:stake_title)      echo "=== CONFIRMACIÓN DE BLOQUEO DE STAKE DE 100 000 APRO ===" ;;
    es:stake_opt_yes)    echo "  [1] Sí (Yes) — depositar y bloquear 100 000 APRO de stake (keystore local)" ;;
    es:stake_opt_no)     echo "  [2] No       — cancelar y eliminar toda la instalación" ;;
    es:stake_opt_wallet) echo "  [3] Billetera (Wallet) — confirmar la transferencia de stake en Telegram o Billetera Nativa" ;;
    es:stake_prompt)     echo "¿Confirmar bloqueo del stake de 100 000 APRO? [Sí/No/Wallet (1/2/3)]: " ;;
    es:wallet_confirm_banner) echo "=== CONFIRMACIÓN DE STAKE EN BILLETERA REQUERIDA ===" ;;
    es:wallet_confirm_notice) echo "Para iniciar el nodo validador, abre Telegram Wallet o la Billetera Nativa y confirma la transferencia de stake." ;;
    es:wallet_confirm_details) echo "La billetera mostrará las condiciones: mínimo 100 000 APRO; las penalizaciones monetarias V2 aún no están activas en Mainnet; demora de retiro de 7 días." ;;
    es:stake_declined)   echo "Stake rechazado. Eliminando todos los archivos y el servicio instalados..." ;;
    es:rollback_done)    echo "Instalación eliminada por completo." ;;
    es:stake_ks_ask)     echo "Introduzca la ruta del archivo keystore local cifrado de su billetera: " ;;
    es:stake_utxo_ask)   echo "Introduzca el txhash UTXO de 64 caracteres hex (>= 100 000 APRO): " ;;
    es:stake_locking)    echo "Bloqueando stake on-chain mediante aperod validator stake-v4..." ;;
    es:stake_waiting)    echo "Esperando confirmación en bloque de la transacción de stake..." ;;
    es:stake_locked)     echo "Stake de 100 000 APRO bloqueado on-chain. Administrador notificado." ;;
    es:stake_failed)     echo "ERROR: no se pudo bloquear el stake on-chain. No se envió notificación al administrador." ;;
    es:done)             echo "=== INSTALACIÓN DE VALIDADOR APEROD MAINNET COMPLETADA ===" ;;
    es:key_backed)       echo "Copia de seguridad de validator.key guardada en:" ;;
    es:fp_label)         echo "Su huella P2P TLS:" ;;
    es:cmds_title)       echo "Comandos útiles de red y saldo:" ;;

    de:need_root)        echo "Bitte als root (sudo bash) ausführen." ;;
    de:need_addr)        echo "APRO-Wallet-Adresse eingeben (mindestens 100.000 APRO erforderlich): " ;;
    de:step_bal)         echo "[0/8] Kontostand wird geprüft (mindestens 100.000 APRO erforderlich)..." ;;
    de:step_deps)        echo "[1/8] Systempakete und Go ${GO_VERSION} werden installiert..." ;;
    de:step_stop)        echo "[2/8] Bestehenden aperod-node stoppen und Schlüssel sichern..." ;;
    de:step_dl)          echo "[3/8] Signiertes Mainnet-Paket (12.4 GB) laden und SHA-256 prüfen..." ;;
    de:step_sha)         echo "      Archiv-SHA-256 wird geprüft (~1–2 Min.), bitte warten..." ;;
    de:step_extract)     echo "[4/8] Entpacke ~20 GB (~3–6 Min.) — bitte nicht abbrechen..." ;;
    de:step_vfy)         echo "[5/8] Kryptografische release-preflight Prüfung (~2–5 Min.) — bitte warten..." ;;
    de:step_inst)        echo "[6/8] Binaries installieren und Daten in ${INSTALL_DIR} überschreiben..." ;;
    de:step_addr)        echo "[7/8] APRO-Adresse setzen, validator.key und Konfiguration erzeugen..." ;;
    de:step_svc)         echo "[8/8] aperod-node Dienst starten und P2P-TLS-Fingerprint vorbereiten..." ;;
    de:wait_tick)        echo "      ... läuft noch, bitte warten" ;;
    de:wait_node)        echo "      Warte auf Bereitschaft des lokalen RPC-Knotens (${STAKE_NODE_URL})..." ;;
    de:wait_node_fail)   echo "FEHLER: Lokaler Knoten war nach ${NODE_READY_TIMEOUT_SEC} s nicht bereit." ;;
    de:bal_ok)           echo "      Guthaben bestätigt (>= 100.000 APRO). Installation wird fortgesetzt." ;;
    de:bal_low)          echo "FEHLER: Installation kann nicht fortgesetzt werden — unzureichendes Guthaben (mindestens 100.000 APRO erforderlich)." ;;
    de:bal_err)          echo "FEHLER: Installation kann nicht fortgesetzt werden — Guthaben >= 100.000 APRO konnte nicht bestätigt werden." ;;
    de:stake_title)      echo "=== BESTÄTIGUNG DER 100.000 APRO STAKE-EINZAHLUNG ===" ;;
    de:stake_opt_yes)    echo "  [1] Ja (Yes)   — 100.000 APRO Stake einzahlen und sperren (lokaler Keystore)" ;;
    de:stake_opt_no)     echo "  [2] Nein (No)  — abbrechen und gesamte Installation entfernen" ;;
    de:stake_opt_wallet) echo "  [3] Wallet     — Stake-Transfer in Telegram Wallet oder Native Wallet bestätigen" ;;
    de:stake_prompt)     echo "100.000 APRO Stake-Sperrung bestätigen? [Ja/Nein/Wallet (1/2/3)]: " ;;
    de:wallet_confirm_banner) echo "=== STAKE-BESTÄTIGUNG IN DER WALLET ERFORDERLICH ===" ;;
    de:wallet_confirm_notice) echo "Um den Validator-Knoten zu starten, öffnen Sie Telegram Wallet oder Native Wallet und bestätigen Sie den Stake-Transfer." ;;
    de:wallet_confirm_details) echo "Die Wallet zeigt die Bedingungen: mindestens 100.000 APRO; monetäre V2-Strafen sind auf Mainnet noch nicht aktiv; 7 Tage Auszahlungsverzögerung." ;;
    de:stake_declined)   echo "Stake abgelehnt. Alle installierten Dateien und der Dienst werden entfernt..." ;;
    de:rollback_done)    echo "Installation vollständig entfernt." ;;
    de:stake_ks_ask)     echo "Pfad zur lokalen verschlüsselten Wallet-Keystore-Datei eingeben: " ;;
    de:stake_utxo_ask)   echo "64-stelligen Hex-UTXO-txhash für Stake-Sperrung eingeben (>= 100.000 APRO): " ;;
    de:stake_locking)    echo "On-chain Stake wird über aperod validator stake-v4 gesperrt..." ;;
    de:stake_waiting)    echo "Warte auf Block-Bestätigung der Stake-Transaktion..." ;;
    de:stake_locked)     echo "100.000 APRO Stake erfolgreich on-chain gesperrt. Admin benachrichtigt." ;;
    de:stake_failed)     echo "FEHLER: On-chain Stake-Sperrung fehlgeschlagen. Admin wurde NICHT benachrichtigt." ;;
    de:done)             echo "=== APEROD MAINNET VALIDATOR-INSTALLATION ABGESCHLOSSEN ===" ;;
    de:key_backed)       echo "Vorhandener validator.key gesichert unter:" ;;
    de:fp_label)         echo "Ihr P2P-TLS-Fingerprint:" ;;
    de:cmds_title)       echo "Befehle für Netzwerk- und Guthabenprüfung:" ;;

    fr:need_root)        echo "Exécutez le programme d'installation en tant que root (sudo bash)." ;;
    fr:need_addr)        echo "Entrez votre adresse APRO (solde minimum requis : 100 000 APRO) : " ;;
    fr:step_bal)         echo "[0/8] Vérification du solde du compte (minimum 100 000 APRO requis)..." ;;
    fr:step_deps)        echo "[1/8] Installation des paquets système et de Go ${GO_VERSION}..." ;;
    fr:step_stop)        echo "[2/8] Arrêt du service aperod-node existant et sauvegarde de la clé..." ;;
    fr:step_dl)          echo "[3/8] Téléchargement du paquet Mainnet signé (12.4 Go) et vérification SHA-256..." ;;
    fr:step_sha)         echo "      Vérification SHA-256 de l'archive (~1–2 min), veuillez patienter..." ;;
    fr:step_extract)     echo "[4/8] Extraction de ~20 Go (~3–6 min) — ne pas interrompre..." ;;
    fr:step_vfy)         echo "[5/8] Vérification cryptographique release-preflight (~2–5 min) — patientez..." ;;
    fr:step_inst)        echo "[6/8] Installation des binaires et écrasement des données dans ${INSTALL_DIR}..." ;;
    fr:step_addr)        echo "[7/8] Configuration de l'adresse APRO, création de validator.key et configuration..." ;;
    fr:step_svc)         echo "[8/8] Démarrage de aperod-node et préparation de l'empreinte P2P TLS..." ;;
    fr:wait_tick)        echo "      ... en cours, veuillez patienter" ;;
    fr:wait_node)        echo "      Attente de la disponibilité du nœud RPC local (${STAKE_NODE_URL})..." ;;
    fr:wait_node_fail)   echo "ERREUR : le nœud local n'est pas prêt après ${NODE_READY_TIMEOUT_SEC} s." ;;
    fr:bal_ok)           echo "      Solde confirmé (>= 100 000 APRO). Poursuite de l'installation." ;;
    fr:bal_low)          echo "ERREUR : impossible de poursuivre l'installation — fonds insuffisants sur le compte (minimum 100 000 APRO requis)." ;;
    fr:bal_err)          echo "ERREUR : impossible de poursuivre l'installation — impossible de confirmer un solde >= 100 000 APRO." ;;
    fr:stake_title)      echo "=== CONFIRMATION DU VERROUILLAGE DE STAKE DE 100 000 APRO ===" ;;
    fr:stake_opt_yes)    echo "  [1] Oui (Yes) — déposer et verrouiller 100 000 APRO de stake (keystore local)" ;;
    fr:stake_opt_no)     echo "  [2] Non (No)  — annuler et supprimer toute l'installation" ;;
    fr:stake_opt_wallet) echo "  [3] Wallet    — confirmer le transfert de stake dans Telegram Wallet ou le Portefeuille Natif" ;;
    fr:stake_prompt)     echo "Confirmer le verrouillage du stake de 100 000 APRO ? [Oui/Non/Wallet (1/2/3)] : " ;;
    fr:wallet_confirm_banner) echo "=== CONFIRMATION DU STAKE REQUISE DANS LE PORTEFEUILLE ===" ;;
    fr:wallet_confirm_notice) echo "Pour démarrer le nœud validateur, ouvrez Telegram Wallet ou le Portefeuille Natif et confirmez le transfert de stake." ;;
    fr:wallet_confirm_details) echo "Le portefeuille affichera les conditions : minimum 100 000 APRO ; les pénalités monétaires V2 ne sont pas encore actives sur Mainnet ; délai de retrait de 7 jours." ;;
    fr:stake_declined)   echo "Stake refusé. Suppression complète des fichiers et du service installés..." ;;
    fr:rollback_done)    echo "Installation entièrement supprimée." ;;
    fr:stake_ks_ask)     echo "Entrez le chemin vers le fichier keystore local chiffré de votre portefeuille : " ;;
    fr:stake_utxo_ask)   echo "Entrez le txhash UTXO de 64 caractères hex (>= 100 000 APRO) : " ;;
    fr:stake_locking)    echo "Verrouillage on-chain du stake via aperod validator stake-v4..." ;;
    fr:stake_waiting)    echo "Attente de la confirmation en bloc de la transaction de stake..." ;;
    fr:stake_locked)     echo "Stake de 100 000 APRO verrouillé on-chain. Administrateur notifié." ;;
    fr:stake_failed)     echo "ERREUR : échec du verrouillage on-chain du stake. L'administrateur n'a PAS été notifié." ;;
    fr:done)             echo "=== INSTALLATION DU VALIDATEUR APEROD MAINNET TERMINÉE ===" ;;
    fr:key_backed)       echo "Clé validator.key existante sauvegardée dans :" ;;
    fr:fp_label)         echo "Votre empreinte P2P TLS :" ;;
    fr:cmds_title)       echo "Commandes de vérification réseau et solde :" ;;

    uk:need_root)        echo "Запустіть інсталятор від root (через sudo bash)." ;;
    uk:need_addr)        echo "Введіть APRO-адресу гаманця (на рахунку має бути щонайменше 100 000 APRO): " ;;
    uk:step_bal)         echo "[0/8] Перевірка балансу рахунку (потрібно щонайменше 100 000 APRO)..." ;;
    uk:step_deps)        echo "[1/8] Встановлення системних пакетів і Go ${GO_VERSION}..." ;;
    uk:step_stop)        echo "[2/8] Зупинка існуючого сервісу aperod-node та резервне копіювання ключа..." ;;
    uk:step_dl)          echo "[3/8] Завантаження підписаного пакета Mainnet (12.4 ГБ) та перевірка SHA-256..." ;;
    uk:step_sha)         echo "      Перевірка SHA-256 архіву (~1–2 хв), зачекайте..." ;;
    uk:step_extract)     echo "[4/8] Розпакування архіву (~20 ГБ, ~3–6 хв) — не переривайте..." ;;
    uk:step_vfy)         echo "[5/8] Криптографічна перевірка release-preflight (~2–5 хв) — не переривайте..." ;;
    uk:step_inst)        echo "[6/8] Встановлення бінарників і перезапис даних Mainnet у ${INSTALL_DIR}..." ;;
    uk:step_addr)        echo "[7/8] Налаштування APRO-адреси, генерація validator.key і конфігурації вузла..." ;;
    uk:step_svc)         echo "[8/8] Налаштування та запуск aperod-node і підготовка P2P TLS fingerprint..." ;;
    uk:wait_tick)        echo "      ... працює, будь ласка зачекайте" ;;
    uk:wait_node)        echo "      Очікування готовності локального RPC-вузла (${STAKE_NODE_URL})..." ;;
    uk:wait_node_fail)   echo "ПОМИЛКА: локальний вузол не став готовим за ${NODE_READY_TIMEOUT_SEC} с." ;;
    uk:bal_ok)           echo "      Баланс підтверджено (>= 100 000 APRO). Продовжуємо встановлення." ;;
    uk:bal_low)          echo "ПОМИЛКА: встановлення не може бути продовжено — на рахунку недостатньо коштів (потрібно щонайменше 100 000 APRO)." ;;
    uk:bal_err)          echo "ПОМИЛКА: встановлення не може бути продовжено — не вдалося підтвердити баланс >= 100 000 APRO." ;;
    uk:stake_title)      echo "=== ПІДТВЕРДЖЕННЯ ВНЕСЕННЯ СТЕЙКУ 100 000 APRO ===" ;;
    uk:stake_opt_yes)    echo "  [1] Так (Yes) — внести та заблокувати стейк 100 000 APRO (локальний keystore)" ;;
    uk:stake_opt_no)     echo "  [2] Ні (No)   — скасувати та повністю видалити встановлення" ;;
    uk:stake_opt_wallet) echo "  [3] Гаманець  — підтвердити переказ стейку в Telegram-гаманці або нативному гаманці" ;;
    uk:stake_prompt)     echo "Підтвердити внесення стейку 100 000 APRO? [Так/Ні/Гаманець (1/2/3)]: " ;;
    uk:wallet_confirm_banner) echo "=== ПОТРІБНЕ ПІДТВЕРДЖЕННЯ СТЕЙКУ В ГАМАНЦІ ===" ;;
    uk:wallet_confirm_notice) echo "Для запуску валідаторської ноди необхідно зайти в Telegram-гаманець або нативний гаманець і підтвердити переказ стейку." ;;
    uk:wallet_confirm_details) echo "У гаманці показано умови: мінімум 100 000 APRO; грошові штрафи V2 у Mainnet ще не активовані; затримка виведення — 7 днів." ;;
    uk:stake_declined)   echo "Внесення стейку відхилено. Видаляємо всі встановлені файли та сервіс..." ;;
    uk:rollback_done)    echo "Встановлення повністю видалено." ;;
    uk:stake_ks_ask)     echo "Введіть шлях до локального зашифрованого файлу гаманця (keystore): " ;;
    uk:stake_utxo_ask)   echo "Введіть 64-символьний hex txhash UTXO (>= 100 000 APRO) для блокування стейку: " ;;
    uk:stake_locking)    echo "Виконується блокування стейку on-chain (aperod validator stake-v4)..." ;;
    uk:stake_waiting)    echo "Очікування підтвердження транзакції стейку у блоці..." ;;
    uk:stake_locked)     echo "Стейк 100 000 APRO успішно заблоковано on-chain. Адміністратора сповіщено." ;;
    uk:stake_failed)     echo "ПОМИЛКА: не вдалося заблокувати стейк on-chain. Сповіщення адміністратору НЕ надіслано." ;;
    uk:done)             echo "=== ВСТАНОВЛЕННЯ ВАЛІДАТОРА APEROD MAINNET ЗАВЕРШЕНО ===" ;;
    uk:key_backed)       echo "Існуючий validator.key збережено у резервну копію:" ;;
    uk:fp_label)         echo "Ваш P2P TLS fingerprint:" ;;
    uk:cmds_title)       echo "Команди перевірки мережі та балансу:" ;;

    *:need_root)         echo "Please run this installer as root (sudo bash)." ;;
    *:need_addr)         echo "Enter your APRO wallet address (must hold at least 100,000 APRO): " ;;
    *:step_bal)          echo "[0/8] Checking account balance (at least 100,000 APRO required)..." ;;
    *:step_deps)         echo "[1/8] Installing system packages and Go ${GO_VERSION}..." ;;
    *:step_stop)         echo "[2/8] Stopping existing aperod-node service and backing up existing key..." ;;
    *:step_dl)           echo "[3/8] Downloading signed Mainnet release bundle (12.4 GB) and verifying SHA-256..." ;;
    *:step_sha)          echo "      Verifying archive SHA-256 (~1–2 min), please wait..." ;;
    *:step_extract)      echo "[4/8] Extracting ~20 GB bundle (~3–6 min) — do not interrupt..." ;;
    *:step_vfy)          echo "[5/8] Running cryptographic release-preflight (~2–5 min) — do not interrupt..." ;;
    *:step_inst)         echo "[6/8] Installing binaries and overwriting Mainnet data in ${INSTALL_DIR}..." ;;
    *:step_addr)         echo "[7/8] Configuring APRO reward address, generating validator.key and node config..." ;;
    *:step_svc)          echo "[8/8] Configuring & starting aperod-node and preparing P2P TLS fingerprint..." ;;
    *:wait_tick)         echo "      ... still running, please wait" ;;
    *:wait_node)         echo "      Waiting for local RPC node readiness (${STAKE_NODE_URL})..." ;;
    *:wait_node_fail)    echo "ERROR: local node did not become ready within ${NODE_READY_TIMEOUT_SEC}s." ;;
    *:bal_ok)            echo "      Wallet balance confirmed (>= 100,000 APRO). Proceeding with installation." ;;
    *:bal_low)           echo "ERROR: installation cannot continue — insufficient funds in the account (at least 100,000 APRO required)." ;;
    *:bal_err)           echo "ERROR: installation cannot continue — unable to verify account balance >= 100,000 APRO." ;;
    *:stake_title)       echo "=== CONFIRM 100,000 APRO STAKE DEPOSIT ===" ;;
    *:stake_opt_yes)     echo "  [1] Yes    — deposit and lock 100,000 APRO stake (local keystore CLI)" ;;
    *:stake_opt_no)      echo "  [2] No     — cancel and completely remove all installed files" ;;
    *:stake_opt_wallet)  echo "  [3] Wallet — confirm the stake transfer in Telegram Wallet or Native Wallet" ;;
    *:stake_prompt)      echo "Confirm locking 100,000 APRO stake? [Yes/No/Wallet (1/2/3)]: " ;;
    *:wallet_confirm_banner)  echo "=== ACTION REQUIRED: CONFIRM STAKE IN YOUR WALLET ===" ;;
    *:wallet_confirm_notice)  echo "To launch your validator node, open Telegram Wallet or Native Wallet and confirm the stake transfer." ;;
    *:wallet_confirm_details) echo "Your wallet will display the terms: 100,000 APRO minimum; Mainnet V2 monetary penalties are not active yet; 7-day withdrawal delay." ;;
    *:apply_failed)      echo "ERROR: failed to register validator application with API (non-2xx/409 response). Please retry." ;;
    *:stake_declined)    echo "Stake deposit declined. Removing all installed files and service..." ;;
    *:rollback_done)     echo "Installation completely removed." ;;
    *:stake_ks_ask)      echo "Enter path to your local encrypted wallet keystore file: " ;;
    *:stake_utxo_ask)    echo "Enter 64-hex UTXO txhash (>= 100,000 APRO) to lock as validator stake: " ;;
    *:stake_locking)     echo "Locking validator stake on-chain via aperod validator stake-v4..." ;;
    *:stake_waiting)     echo "Waiting for stake transaction block confirmation..." ;;
    *:stake_locked)      echo "Stake of 100,000 APRO locked on-chain. Admin has been notified." ;;
    *:stake_failed)      echo "ERROR: failed to lock validator stake on-chain. Admin was NOT notified." ;;
    *:done)              echo "=== APEROD MAINNET VALIDATOR INSTALLATION COMPLETE ===" ;;
    *:key_backed)        echo "Existing validator.key backed up to:" ;;
    *:fp_label)          echo "Your P2P TLS fingerprint:" ;;
    *:cmds_title)        echo "Network & balance check commands:" ;;
  esac
}

# Read interactive input even when executed via `curl ... | sudo bash` (stdin is a pipe).
# Uses stdin if it's a TTY, otherwise falls back to /dev/tty when a controlling terminal exists.
has_controlling_tty() {
  ( : </dev/tty ) 2>/dev/null
}

read_interactive() {
  local prompt="$1"
  local _val=""
  if [ -t 0 ]; then
    printf '%s' "$prompt" >&2
    IFS= read -r _val || return 1
  elif has_controlling_tty; then
    printf '%s' "$prompt" > /dev/tty
    IFS= read -r _val < /dev/tty || return 1
  else
    return 1
  fi
  printf '%s' "$_val"
  return 0
}

# Pure POSIX big-integer comparison: returns 0 if decimal string $1 >= decimal string $2
uint_ge() {
  local a="$1" b="$2"
  a="$(printf '%s' "$a" | sed 's/^0*//')"
  b="$(printf '%s' "$b" | sed 's/^0*//')"
  [ -z "$a" ] && a="0"
  [ -z "$b" ] && b="0"
  if [ "${#a}" -gt "${#b}" ]; then
    return 0
  elif [ "${#a}" -lt "${#b}" ]; then
    return 1
  fi
  [ "$a" = "$b" ] || [ "$a" \> "$b" ]
}

run_with_progress() {
  local watch_dir="$1"
  shift
  local start_ts
  start_ts="$(date +%s)"
  "$@" &
  local pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 5
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    local now elapsed mins secs extra
    now="$(date +%s)"
    elapsed=$((now - start_ts))
    mins=$((elapsed / 60))
    secs=$((elapsed % 60))
    extra=""
    if [ -n "$watch_dir" ] && [ -d "$watch_dir" ]; then
      extra=" [$(du -sh "$watch_dir" 2>/dev/null | awk '{print $1}') / ~20G]"
    fi
    printf '%s (%dm %02ds)%s\n' "$(msg wait_tick)" "$mins" "$secs" "$extra"
  done
  wait "$pid"
}

STAGE_DIR=""
rollback_installation() {
  msg stake_declined
  if [ "$TEST_MODE" != "1" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop aperod-node.service 2>/dev/null || true
    systemctl disable aperod-node.service 2>/dev/null || true
  fi
  rm -f "${SYSTEMD_DIR}/aperod-node.service"
  rm -rf "${SYSTEMD_DIR}/aperod-node.service.d"
  if [ "$TEST_MODE" != "1" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -rf "$INSTALL_DIR"
  rm -f "${ETC_DIR}/node.yaml"
  rm -f "${BIN_DIR}/aperod-node" "${BIN_DIR}/aperod" "${BIN_DIR}/mainnet-bootstrap-attest"
  if [ -n "$STAGE_DIR" ]; then
    rm -rf "$STAGE_DIR"
  fi
  msg rollback_done
}

# Step [0/8]: Pure POSIX + curl fail-closed balance check (no python3/jq required before Step 1)
check_min_balance_or_abort() {
  msg step_bal
  if [ -z "$REWARD_ADDRESS" ]; then
    REWARD_ADDRESS="$(read_interactive "$(msg need_addr)" || true)"
  fi
  REWARD_ADDRESS="$(printf '%s' "$REWARD_ADDRESS" | tr -d '[:space:]')"
  # Strict character whitelist prevents JSON injection and invalid addresses
  if [ -z "$REWARD_ADDRESS" ] || ! printf '%s' "$REWARD_ADDRESS" | grep -Eq '^[A-Za-z0-9_-]{8,128}$'; then
    msg bal_low >&2
    exit 1
  fi

  local bal_json=""
  if command -v curl >/dev/null 2>&1; then
    bal_json="$(curl -sS --max-time 15 -X POST "${BALANCE_API_URL}" \
      -H "Content-Type: application/json" \
      -d "{\"address\":\"${REWARD_ADDRESS}\"}" 2>/dev/null || true)"
  elif command -v wget >/dev/null 2>&1; then
    bal_json="$(wget -qO- --timeout=15 --header="Content-Type: application/json" \
      --post-data="{\"address\":\"${REWARD_ADDRESS}\"}" "${BALANCE_API_URL}" 2>/dev/null || true)"
  fi

  if [ -z "$bal_json" ]; then
    msg bal_err >&2
    exit 1
  fi

  local c_base c_apr
  c_base="$(printf '%s' "$bal_json" | sed -n 's/.*"confirmed_base"[[:space:]]*:[[:space:]]*"\?\([0-9][0-9]*\)"\?.*/\1/p' | head -n 1)"
  c_apr="$(printf '%s' "$bal_json" | sed -n 's/.*"confirmed_apr"[[:space:]]*:[[:space:]]*"\?\([0-9.][0-9.]*\)"\?.*/\1/p' | head -n 1)"

  if [ -z "$c_base" ]; then
    msg bal_err >&2
    exit 1
  fi

  if uint_ge "$c_base" "$MIN_STAKE_BASE"; then
    echo "      Balance: ${c_apr:-$c_base} APRO"
    msg bal_ok
    return 0
  else
    echo "      Balance: ${c_apr:-0} APRO / ${MIN_STAKE_APRO} APRO" >&2
    msg bal_low >&2
    exit 1
  fi
}

CONFIRM_STAKE_RESULT=""
prompt_stake_confirmation() {
  local answer="$CONFIRM_STAKE_CHOICE"
  echo ""
  msg stake_title
  msg stake_opt_yes
  msg stake_opt_no
  msg stake_opt_wallet
  if [ -z "$answer" ]; then
    answer="$(read_interactive "$(msg stake_prompt)" || printf 'no')"
  fi
  answer="$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$answer" in
    1|y|yes|да|д|так|т|ja|j|oui|o|sí|si|s|evet|e|是)
      CONFIRM_STAKE_RESULT="cli"
      return 0
      ;;
    3|w|wallet|кошелек|кошелёк|гаманець|钱包|cüzdan|billetera)
      CONFIRM_STAKE_RESULT="wallet"
      return 0
      ;;
    *)
      CONFIRM_STAKE_RESULT="decline"
      return 1
      ;;
  esac
}

wait_for_local_node_ready() {
  msg wait_node
  local deadline=$(( $(date +%s) + NODE_READY_TIMEOUT_SEC ))
  while [ "$(date +%s)" -le "$deadline" ]; do
    local st_json
    st_json="$(curl -sS --max-time 5 "${STAKE_NODE_URL}/api/v1/status" 2>/dev/null || true)"
    if [ -n "$st_json" ]; then
      local ready
      ready="$(python3 - "$st_json" <<'PYRDY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    h = int(d.get("height", 0))
    if h > 0 and d.get("syncing") is False and d.get("utxo_rebuilding") is False:
        print("yes")
    else:
        print("no")
except Exception:
    print("no")
PYRDY
)"
      if [ "$ready" = "yes" ]; then
        if [ -z "$STAKE_GENESIS_HASH" ]; then
          local g_json
          g_json="$(curl -sS --max-time 5 "${STAKE_NODE_URL}/api/v1/blocks/0" 2>/dev/null || true)"
          STAKE_GENESIS_HASH="$(python3 - "$g_json" <<'PYGEN'
import json, sys
try:
    d = json.loads(sys.argv[1])
    h = str(d.get("hash") or d.get("Hash") or "").strip().lower()
    print(h if len(h) == 64 else "")
except Exception:
    print("")
PYGEN
)"
        fi
        return 0
      fi
    fi
    sleep 1
  done
  msg wait_node_fail >&2
  return 1
}

if [ "$SKIP_ROOT_CHECK" != "1" ] && [ "$(id -u)" -ne 0 ]; then
  msg need_root >&2
  exit 1
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "Unsupported architecture: ${ARCH} (Linux x86_64 required)." >&2
  exit 1
fi

# [0/8] Fail-closed balance gate BEFORE touching services, disk, or downloading anything
check_min_balance_or_abort

TS="$(date -u +%Y%m%dT%H%M%SZ)"
STAGE_DIR=""
cleanup() { if [ -n "$STAGE_DIR" ]; then rm -rf "$STAGE_DIR"; fi; }
trap cleanup EXIT

if [ "$TEST_MODE" = "1" ]; then
  mkdir -p "${INSTALL_DIR}/payload/state/mainnet" "${INSTALL_DIR}/payload/config" "${INSTALL_DIR}/payload/bin" "$ETC_DIR" "$SYSTEMD_DIR" "$BIN_DIR"
  cat > "${INSTALL_DIR}/payload/config/node.yaml" <<'JSON'
{
  "data_dir": "state/mainnet",
  "api": {
    "listen": "127.0.0.1:8545"
  },
  "consensus": {
    "non_validator": false,
    "oracle_url": "https://api.aperod.com/api/v1/oracle/price"
  },
  "p2p": {}
}
JSON
else
  # [1/8] Dependencies & Go 1.26.11
  msg step_deps
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl git tar gzip jq ca-certificates python3 >/dev/null

  export PATH="/usr/local/go/bin:${PATH}"
  if ! command -v go >/dev/null 2>&1 || [ "$(go env GOVERSION 2>/dev/null || true)" != "go${GO_VERSION}" ]; then
    curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o "/tmp/go${GO_VERSION}.tar.gz"
    echo "${GO_SHA256}  /tmp/go${GO_VERSION}.tar.gz" | sha256sum -c -
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "/tmp/go${GO_VERSION}.tar.gz"
    rm -f "/tmp/go${GO_VERSION}.tar.gz"
    printf 'export PATH="/usr/local/go/bin:$PATH"\n' > /etc/profile.d/go.sh
  fi
  go version

  # [2/8] Stop existing service & safely back up any existing validator.key
  msg step_stop
  if systemctl list-unit-files | grep -q '^aperod-node\.service'; then
    systemctl stop aperod-node.service || true
  fi
  for existing_key in \
    "${INSTALL_DIR}/payload/state/mainnet/validator.key" \
    "/var/lib/aperod/mainnet/validator.key" \
    "/var/lib/aperod/validator.key"; do
    if [ -f "$existing_key" ]; then
      KEY_BACKUP="/root/aperod-validator-key-backup-${TS}.key"
      install -m 600 "$existing_key" "$KEY_BACKUP"
      msg key_backed
      echo "  ${KEY_BACKUP}"
      break
    fi
  done

  # [3/8] Download signed Mainnet release bundle & verify pinned SHA-256
  msg step_dl
  STAGE_DIR="$(mktemp -d /var/tmp/aperod-mainnet-install.XXXXXXXXXX)"
  chmod 700 "$STAGE_DIR"
  curl -fSL --retry 3 --retry-delay 5 --continue-at - \
    "${RELEASE_BASE_URL}/${RELEASE_ARCHIVE}" -o "${STAGE_DIR}/${RELEASE_ARCHIVE}"
  msg step_sha
  run_with_progress "" bash -c "printf '%s  %s\n' '${RELEASE_ARCHIVE_SHA256}' '${STAGE_DIR}/${RELEASE_ARCHIVE}' | sha256sum -c -"

  # [4/8] Extract archive with live size progress
  msg step_extract
  run_with_progress "${STAGE_DIR}/payload" tar -xzf "${STAGE_DIR}/${RELEASE_ARCHIVE}" -C "$STAGE_DIR"

  # [5/8] Cryptographic release-preflight with live timer
  msg step_vfy
  chmod 755 "${STAGE_DIR}/tools/mainnet-bootstrap-attest"
  run_with_progress "" "${STAGE_DIR}/tools/mainnet-bootstrap-attest" release-preflight \
    --payload "${STAGE_DIR}/payload" \
    --source-commit "${SOURCE_COMMIT}" \
    --manifest "${STAGE_DIR}/release-signed.json" \
    --authority-fork-sha256 "${AUTHORITY_FORK_SHA256}" \
    --avm-activation-height "${AVM_ACTIVATION_HEIGHT}" \
    --validator-install-profile \
    --validator-install-api-listen 127.0.0.1:8545

  # [6/8] Install binaries & overwrite Mainnet data directory
  msg step_inst
  if ! id -u aperod >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin aperod
  fi

  install -m 755 "${STAGE_DIR}/payload/bin/aperod-node" "${BIN_DIR}/aperod-node"
  install -m 755 "${STAGE_DIR}/payload/bin/aperod" "${BIN_DIR}/aperod"
  install -m 755 "${STAGE_DIR}/tools/mainnet-bootstrap-attest" "${BIN_DIR}/mainnet-bootstrap-attest"

  rm -rf "$INSTALL_DIR"
  mkdir -p "$INSTALL_DIR" "$ETC_DIR"
  mv "${STAGE_DIR}/payload" "${INSTALL_DIR}/payload"
  mv "${STAGE_DIR}/release-signed.json" "${INSTALL_DIR}/release-signed.json"
fi

# [7/8] Configure reward address, generate validator.key (0600), local api_key & node.yaml
msg step_addr
VAL_KEY_PATH="${INSTALL_DIR}/payload/state/mainnet/validator.key"
KEYGEN_OUT="$("${BIN_DIR}/aperod" wallet keygen)"
VAL_PRIV_HEX="$(printf '%s\n' "$KEYGEN_OUT" | awk '/^Private:/ {print $2}' | tr -d '[:space:]')"
VAL_PUB_HEX="$(printf '%s\n' "$KEYGEN_OUT" | awk '/^Public:/ {print $2}' | tr -d '[:space:]')"

if [ -z "$VALIDATOR_ALIAS" ]; then
  VALIDATOR_ALIAS="$(python3 - "$VAL_PUB_HEX" <<'PYLBL'
import sys
pub = sys.argv[1].strip()
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LABEL_LENGTH = 8
LABEL_SPACE = len(ALPHABET) ** LABEL_LENGTH
val = 0
for i in range(0, len(pub), 2):
    val = (val * 256 + int(pub[i:i+2], 16)) % LABEL_SPACE
chars = []
for _ in range(LABEL_LENGTH):
    chars.append(ALPHABET[val % len(ALPHABET)])
    val //= len(ALPHABET)
print("".join(reversed(chars)))
PYLBL
)"
fi

python3 -c '
import os, sys
p = sys.argv[1]
raw = bytes.fromhex(sys.stdin.read().strip())
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(fd, raw)
finally:
    os.close(fd)
' "$VAL_KEY_PATH" <<< "$VAL_PRIV_HEX"
# Clear private key from shell memory; stake-v4 reads VAL_KEY_PATH directly
unset VAL_PRIV_HEX KEYGEN_OUT

NODE_CFG="${INSTALL_DIR}/payload/config/node.yaml"
STAKE_API_KEY="$(APEROD_EXPLICIT_API_KEY="$STAKE_API_KEY" python3 - "$NODE_CFG" "$REWARD_ADDRESS" "$RELAY_TLS_FINGERPRINT" <<'PYCFG'
import json, os, secrets, sys
p, addr, relay_fp = sys.argv[1], sys.argv[2], sys.argv[3].strip().lower()
explicit_key = os.environ.get("APEROD_EXPLICIT_API_KEY", "").strip()
cfg = json.load(open(p, "r", encoding="utf-8"))
consensus = cfg.setdefault("consensus", {})
if addr:
    consensus["reward_address"] = addr

api_cfg = cfg.setdefault("api", {})
api_key = explicit_key or str(api_cfg.get("api_key") or "").strip() or secrets.token_hex(32)
api_cfg["api_key"] = api_key

# Connect validators exclusively through the public relay domain (auto-follows IP updates in DNS)
p2p = cfg.setdefault("p2p", {})
p2p["bootnodes"] = ["relay.aperod.com:30303"]
p2p["allowed_peers"] = [relay_fp]
p2p["peer_whitelist"] = []

with open(p, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
print(api_key)
PYCFG
)"

ln -sfn "$NODE_CFG" "${ETC_DIR}/node.yaml"
if [ "$TEST_MODE" != "1" ]; then
  chown -R aperod:aperod "$INSTALL_DIR"
fi
chmod 750 "$INSTALL_DIR" "${INSTALL_DIR}/payload" "${INSTALL_DIR}/payload/config"
chmod 600 "$NODE_CFG" "$VAL_KEY_PATH"

# [8/8] Install systemd unit, open P2P port if UFW is active, prepare P2P TLS fingerprint & start node
msg step_svc
cat > "${SYSTEMD_DIR}/aperod-node.service" <<UNIT
[Unit]
Description=Aperod Mainnet Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aperod
Group=aperod
WorkingDirectory=${INSTALL_DIR}/payload
ExecStart=${BIN_DIR}/aperod-node --config ${NODE_CFG}
Restart=on-failure
RestartSec=5
TimeoutStopSec=300
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

if [ "$TEST_MODE" != "1" ] && command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 30303/tcp >/dev/null || true
fi

DATA_DIR="$(python3 - "$NODE_CFG" "${INSTALL_DIR}/payload" <<'PYDIR'
import json, os, sys
cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
d = cfg.get("data_dir") or "data"
if not os.path.isabs(d):
    d = os.path.join(sys.argv[2], d)
print(os.path.normpath(d))
PYDIR
)"
P2P_KEY_PATH="${DATA_DIR}/p2p_identity.key"
mkdir -p "$DATA_DIR"
if [ ! -f "$P2P_KEY_PATH" ] || [ "$(stat -c '%s' "$P2P_KEY_PATH" 2>/dev/null || echo 0)" != "64" ]; then
  P2P_KEYGEN_OUT="$("${BIN_DIR}/aperod" wallet keygen)"
  P2P_PRIV_HEX="$(printf '%s\n' "$P2P_KEYGEN_OUT" | awk '/^Private:/ {print $2}' | tr -d '[:space:]')"
  python3 -c '
import os, sys
p = sys.argv[1]
raw = bytes.fromhex(sys.stdin.read().strip())
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(fd, raw)
finally:
    os.close(fd)
' "$P2P_KEY_PATH" <<< "$P2P_PRIV_HEX"
  unset P2P_PRIV_HEX P2P_KEYGEN_OUT
fi
if [ "$TEST_MODE" != "1" ]; then
  chown aperod:aperod "$P2P_KEY_PATH"
fi
chmod 600 "$P2P_KEY_PATH"

P2P_FP="$(python3 - "$P2P_KEY_PATH" <<'PYFP'
import hashlib, sys
raw = open(sys.argv[1], "rb").read()
pub = raw[32:64]
spki_der = bytes.fromhex("302a300506032b6570032100") + pub
print(hashlib.sha256(spki_der).hexdigest())
PYFP
)"

if [ "$TEST_MODE" != "1" ]; then
  systemctl daemon-reload
  systemctl enable aperod-node.service >/dev/null
  systemctl restart aperod-node.service
fi

# Final interactive confirmation to lock 100,000 APRO stake (Yes / No / Wallet) via /dev/tty
if ! prompt_stake_confirmation; then
  rollback_installation
  exit 2
fi

if [ "$CONFIRM_STAKE_RESULT" = "wallet" ]; then
  APPLY_PAYLOAD="$(python3 - "$VAL_PUB_HEX" "$VALIDATOR_ALIAS" "$REWARD_ADDRESS" "$P2P_FP" <<'PYAPPW'
import json, sys
payload = {
    "pubKey": sys.argv[1],
    "alias": sys.argv[2],
    "address": sys.argv[3],
    "endpoint": "",
    "stakeConfirmed": False,
}
if len(sys.argv[4].strip()) == 64:
    payload["p2pFingerprint"] = sys.argv[4].strip().lower()
print(json.dumps(payload))
PYAPPW
)"
  APPLY_HTTP_CODE="$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -X POST "${APPLY_API_URL}" \
    -H "Content-Type: application/json" \
    -d "${APPLY_PAYLOAD}" 2>/dev/null || echo "000")"
  case "$APPLY_HTTP_CODE" in
    200|201|409)
      ;;
    *)
      msg apply_failed >&2
      echo "  HTTP status: ${APPLY_HTTP_CODE} (${APPLY_API_URL})" >&2
      exit 1
      ;;
  esac

  # Install automatic wallet-confirmed stake/unstake sync timer on this validator host
  if curl -fsSL --max-time 15 "${RELEASE_BASE_URL}/aperod-stake-sync.py" -o "${BIN_DIR}/aperod-stake-sync.py" 2>/dev/null; then
    chmod 0755 "${BIN_DIR}/aperod-stake-sync.py"
    cat > "${SYSTEMD_DIR}/aperod-stake-sync.service" <<EOF
[Unit]
Description=Aperod Validator Stake Sync (pulls wallet-confirmed stake/unstake for local validator.key)
After=aperod-node.service

[Service]
Type=oneshot
Environment=APEROD_VALIDATOR_KEY=${VAL_KEY_PATH}
Environment=APEROD_NODE_CONFIG=${ETC_DIR}/node.yaml
ExecStart=/usr/bin/python3 ${BIN_DIR}/aperod-stake-sync.py
EOF
    cat > "${SYSTEMD_DIR}/aperod-stake-sync.timer" <<EOF
[Unit]
Description=Run Aperod Validator Stake Sync every 15 seconds

[Timer]
OnBootSec=15s
OnUnitActiveSec=15s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now aperod-stake-sync.timer >/dev/null 2>&1 || true
  fi

  echo ""
  msg done
  echo "  Install dir:       ${INSTALL_DIR}"
  echo "  Config:            ${ETC_DIR}/node.yaml"
  echo "  Validator pubKey:  ${VAL_PUB_HEX}"
  echo "  Validator alias:   ${VALIDATOR_ALIAS}"
  echo "  Reward address:    ${REWARD_ADDRESS}"
  if [ -n "$P2P_FP" ]; then
    msg fp_label
    echo "  ${P2P_FP}"
  fi
  echo ""
  echo "======================================================================"
  msg wallet_confirm_banner
  msg wallet_confirm_notice
  msg wallet_confirm_details
  echo "  Wallet address:    ${REWARD_ADDRESS}"
  echo "======================================================================"
  echo ""
  msg cmds_title
  echo "  systemctl status aperod-node --no-pager"
  echo "  journalctl -u aperod-node -f"
  echo "  curl -sS http://127.0.0.1:8545/api/v1/status | jq ."
  echo "  curl -sS http://127.0.0.1:8545/api/v1/chain/identity-evidence | jq ."
  exit 0
fi

# Wait for local node RPC readiness and discover genesis hash if not supplied
if ! wait_for_local_node_ready; then
  msg stake_failed >&2
  exit 1
fi
if [ -z "$STAKE_GENESIS_HASH" ] || ! printf '%s' "$STAKE_GENESIS_HASH" | grep -Eq '^[0-9a-f]{64}$'; then
  msg stake_failed >&2
  exit 1
fi

# Collect local keystore path and owned UTXO txhash via /dev/tty if not provided by flags
if [ -z "$STAKE_KEYSTORE" ]; then
  STAKE_KEYSTORE="$(read_interactive "$(msg stake_ks_ask)" || true)"
fi
STAKE_KEYSTORE="$(printf '%s' "$STAKE_KEYSTORE" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
if [ -z "$STAKE_KEYSTORE" ] || [ ! -f "$STAKE_KEYSTORE" ]; then
  msg stake_failed >&2
  exit 1
fi

if [ -z "$STAKE_UTXO_TXHASH" ]; then
  STAKE_UTXO_TXHASH="$(read_interactive "$(msg stake_utxo_ask)" || true)"
fi
STAKE_UTXO_TXHASH="$(printf '%s' "$STAKE_UTXO_TXHASH" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
if [ -z "$STAKE_UTXO_TXHASH" ] || ! printf '%s' "$STAKE_UTXO_TXHASH" | grep -Eq '^[0-9a-f]{64}$'; then
  msg stake_failed >&2
  exit 1
fi

# Submit v4 stake using private validator key file (0600) and APEROD_API_KEY via env.
# Stream output via tee so the interactive "Keystore password:" prompt stays visible
# and redirect stdin from /dev/tty when invoked through `curl | sudo bash`.
msg stake_locking
STAKE_LOG="$(mktemp)"
run_stake_v4() {
  if [ ! -t 0 ] && has_controlling_tty; then
    APEROD_API_KEY="${STAKE_API_KEY}" "${BIN_DIR}/aperod" validator stake-v4 \
      --node "$STAKE_NODE_URL" \
      --genesis-hash "$STAKE_GENESIS_HASH" \
      --keystore "$STAKE_KEYSTORE" \
      --validator-key-file "$VAL_KEY_PATH" \
      --utxo-txhash "$STAKE_UTXO_TXHASH" \
      --utxo-idx "$STAKE_UTXO_IDX" \
      --amount-napr "$STAKE_AMOUNT_NAPR" \
      --submit < /dev/tty 2>&1 | tee "$STAKE_LOG"
  else
    APEROD_API_KEY="${STAKE_API_KEY}" "${BIN_DIR}/aperod" validator stake-v4 \
      --node "$STAKE_NODE_URL" \
      --genesis-hash "$STAKE_GENESIS_HASH" \
      --keystore "$STAKE_KEYSTORE" \
      --validator-key-file "$VAL_KEY_PATH" \
      --utxo-txhash "$STAKE_UTXO_TXHASH" \
      --utxo-idx "$STAKE_UTXO_IDX" \
      --amount-napr "$STAKE_AMOUNT_NAPR" \
      --submit 2>&1 | tee "$STAKE_LOG"
  fi
}

if ! run_stake_v4; then
  rm -f "$STAKE_LOG"
  msg stake_failed >&2
  exit 1
fi

STAKE_TX_HASH="$(grep -Eo '[0-9a-fA-F]{64}' "$STAKE_LOG" | tail -n 1 | tr '[:upper:]' '[:lower:]' || true)"
rm -f "$STAKE_LOG"

# Register validator with stakeConfirmed=true and poll /validators/confirm-stake until block inclusion
APPLY_PAYLOAD="$(python3 - "$VAL_PUB_HEX" "$VALIDATOR_ALIAS" "$REWARD_ADDRESS" "$P2P_FP" "$STAKE_TX_HASH" <<'PYAPP'
import json, sys
payload = {
    "pubKey": sys.argv[1],
    "alias": sys.argv[2],
    "address": sys.argv[3],
    "endpoint": "",
    "stakeConfirmed": True,
}
if len(sys.argv[4].strip()) == 64:
    payload["p2pFingerprint"] = sys.argv[4].strip().lower()
if len(sys.argv[5].strip()) == 64:
    payload["stakeTxHash"] = sys.argv[5].strip().lower()
print(json.dumps(payload))
PYAPP
)"

APPLY_RESP="$(curl -sS --max-time 20 -X POST "${APPLY_API_URL}" \
  -H "Content-Type: application/json" \
  -d "${APPLY_PAYLOAD}" 2>/dev/null || true)"

STAKE_VERIFIED="$(python3 - "$APPLY_RESP" <<'PYVFY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print("true" if d.get("stakeVerified") is True else "false")
except Exception:
    print("false")
PYVFY
)"

if [ "$STAKE_VERIFIED" != "true" ]; then
  msg stake_waiting
  CONFIRM_PAYLOAD="$(python3 - "$VAL_PUB_HEX" "$STAKE_TX_HASH" <<'PYCNF'
import json, sys
p = {"pubKey": sys.argv[1]}
if len(sys.argv[2].strip()) == 64:
    p["stakeTxHash"] = sys.argv[2].strip().lower()
print(json.dumps(p))
PYCNF
)"
  attempt=1
  while [ "$attempt" -le "$CONFIRM_POLL_MAX_ATTEMPTS" ]; do
    sleep "$CONFIRM_POLL_INTERVAL_SEC"
    CONFIRM_RESP="$(curl -sS --max-time 20 -X POST "${CONFIRM_STAKE_API_URL}" \
      -H "Content-Type: application/json" \
      -d "${CONFIRM_PAYLOAD}" 2>/dev/null || true)"
    STAKE_VERIFIED="$(python3 - "$CONFIRM_RESP" <<'PYVFY2'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print("true" if d.get("stakeVerified") is True else "false")
except Exception:
    print("false")
PYVFY2
)"
    if [ "$STAKE_VERIFIED" = "true" ]; then
      break
    fi
    attempt=$((attempt + 1))
  done
fi

if [ "$STAKE_VERIFIED" = "true" ]; then
  msg stake_locked
else
  msg stake_failed >&2
  exit 1
fi

echo ""
msg done
echo "  Install dir:       ${INSTALL_DIR}"
echo "  Config:            ${ETC_DIR}/node.yaml"
echo "  Validator pubKey:  ${VAL_PUB_HEX}"
echo "  Validator alias:   ${VALIDATOR_ALIAS}"
echo "  Reward address:    ${REWARD_ADDRESS}"
if [ -n "$P2P_FP" ]; then
  msg fp_label
  echo "  ${P2P_FP}"
fi
echo ""
msg cmds_title
echo "  systemctl status aperod-node --no-pager"
echo "  journalctl -u aperod-node -f"
echo "  curl -sS http://127.0.0.1:8545/api/v1/status | jq ."
echo "  curl -sS http://127.0.0.1:8545/api/v1/chain/identity-evidence | jq ."
