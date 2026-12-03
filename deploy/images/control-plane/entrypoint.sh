#!/bin/sh
# Papel do processo do Control Plane (uma imagem, vários Deployments/serviços):
#   web             Laravel Octane em FrankenPHP (modo worker), HTTP em :8000 (OCTANE_PORT)
#   horizon         filas Redis (Horizon)
#   reverb          WebSocket (Reverb) em :8080 (REVERB_SERVER_PORT)
#   scheduler       agendador (schedule:work)
#   telemetry-live  LISTEN do PostgreSQL → Reverb (Live Tail, docs/11)
#   migrate         php artisan migrate --force + papéis/permissões novos (idempotente; Job/initContainer antes dos demais)
#   artisan <args>  qualquer comando artisan; outro comando é executado como está
set -eu

role="${1:-web}"
[ "$#" -gt 0 ] && shift

# Root somente leitura (Kubernetes): storage/ e bootstrap/cache chegam como volumes vazios; recria a árvore.
# packages.php/services.php em bootstrap/cache são regenerados pelo Laravel no primeiro boot.
mkdir -p /app/storage/app/private /app/storage/app/public /app/storage/framework/cache/data \
    /app/storage/framework/sessions /app/storage/framework/views /app/storage/logs /app/bootstrap/cache

case "$role" in
    web | horizon | reverb | scheduler | telemetry-live)
        # Config/rotas/eventos em cache: o ambiente só existe em runtime (Secrets/ConfigMaps). Sem view:cache
        # (`optimize`): módulos registram pastas de views que não existem e ele aborta.
        php artisan config:cache --no-interaction >/dev/null
        php artisan route:cache --no-interaction >/dev/null
        php artisan event:cache --no-interaction >/dev/null
        ;;
esac

case "$role" in
    web)
        exec php artisan octane:frankenphp --host=0.0.0.0 --port="${OCTANE_PORT:-8000}" \
            --workers="${OCTANE_WORKERS:-auto}" --max-requests="${OCTANE_MAX_REQUESTS:-500}" --log-level="${OCTANE_LOG_LEVEL:-warn}" "$@"
        ;;
    horizon) exec php artisan horizon "$@" ;;
    reverb) exec php artisan reverb:start --host=0.0.0.0 --port="${REVERB_SERVER_PORT:-8080}" "$@" ;;
    scheduler) exec php artisan schedule:work "$@" ;;
    telemetry-live)
        # Sem handler de sinal no comando: como PID 1 o SIGTERM seria ignorado (SIGKILL após o prazo).
        php artisan telemetry:live "$@" &
        child=$!
        trap 'kill -TERM "$child" 2>/dev/null; wait "$child" || true; exit 0' TERM INT
        wait "$child"
        ;;
    # Permissões novas de uma versão só existem após o seeder de papéis (idempotente, preserva a matriz editada).
    migrate) php artisan migrate --force --no-interaction "$@" && exec php artisan db:seed --class='Modules\Core\Database\Seeders\CoreDatabaseSeeder' --force --no-interaction ;;
    artisan) exec php artisan "$@" ;;
    *) exec "$role" "$@" ;;
esac
