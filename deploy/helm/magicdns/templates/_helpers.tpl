{{- define "magicdns.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{- else -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}

{{- define "magicdns.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* selector labels: (dict "ctx" $ "component" "web") */}}
{{- define "magicdns.selector" -}}
app.kubernetes.io/name: {{ .ctx.Chart.Name }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* image: (dict "ctx" $ "image" .Values.images.x) */}}
{{- define "magicdns.image" -}}
{{- printf "%s:%s%s" .image.repository (default .ctx.Chart.AppVersion .image.tag) (default "" .image.tagSuffix) -}}
{{- with .image.digest }}@{{ . }}{{ end -}}
{{- end -}}

{{/* Pod annotation: restart when the chart-generated Secret changes (its inputs are values; generated keys never change after install). */}}
{{- define "magicdns.secretChecksum" -}}
{{- if not .Values.secrets.existingSecret -}}
checksum/secret: {{ list .Values.secrets .Values.database .Values.redisConfig .Values.postgresql.auth | toJson | sha256sum | trunc 16 }}
{{- end -}}
{{- end -}}

{{/* Workload metadata annotation for Stakater Reloader (secrets.reloader). */}}
{{- define "magicdns.reloader" -}}
{{- if .Values.secrets.reloader -}}
annotations: { secret.reloader.stakater.com/reload: {{ include "magicdns.secretName" . | quote }} }
{{- end -}}
{{- end -}}

{{- define "magicdns.secretName" -}}
{{- default (printf "%s-secrets" (include "magicdns.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "magicdns.dbHost" -}}
{{- if .Values.postgresql.enabled -}}{{ printf "%s-postgresql" .Release.Name }}{{- else -}}{{ required "database.host é obrigatório (ou postgresql.enabled=true)" .Values.database.host }}{{- end -}}
{{- end -}}

{{- define "magicdns.redisHost" -}}
{{- if .Values.redis.enabled -}}{{ printf "%s-redis-master" .Release.Name }}{{- else -}}{{ required "redisConfig.host é obrigatório (ou redis.enabled=true)" .Values.redisConfig.host }}{{- end -}}
{{- end -}}

{{- define "magicdns.webUrl" -}}
{{- printf "http://%s-web:%v" (include "magicdns.fullname" .) .Values.controlPlane.service.port -}}
{{- end -}}

{{- define "magicdns.natsUrl" -}}
{{- if .Values.nats.enabled -}}{{ printf "tls://%s-nats:4222" (include "magicdns.fullname" .) }}{{- else -}}{{ required "nats.externalUrl é obrigatório com nats.enabled=false" .Values.nats.externalUrl }}{{- end -}}
{{- end -}}

{{- define "magicdns.caConfigMap" -}}
{{- default (printf "%s-internal-ca" (include "magicdns.fullname" .)) .Values.internalCA.existingConfigMap -}}
{{- end -}}

{{/* Writable paths of the Control Plane image (volumes declared in controlplane.yaml). */}}
{{- define "magicdns.cpMounts" -}}
- { name: storage, mountPath: /app/storage }
- { name: bootstrap-cache, mountPath: /app/bootstrap/cache }
- { name: caddy-config, mountPath: /config }
- { name: caddy-data, mountPath: /data }
- { name: tmp, mountPath: /tmp }
{{- end -}}

{{/* Env shared by every Control Plane role. */}}
{{- define "magicdns.cpEnv" -}}
- name: DB_PASSWORD
  valueFrom: { secretKeyRef: { name: {{ include "magicdns.secretName" . }}, key: DB_PASSWORD } }
- name: REDIS_PASSWORD
  valueFrom: { secretKeyRef: { name: {{ include "magicdns.secretName" . }}, key: REDIS_PASSWORD, optional: true } }
{{- range $k := list "APP_KEY" "MAGICDNS_INTERNAL_SECRET" "MAGICDNS_SECRETS_KEY" "REVERB_APP_KEY" "REVERB_APP_SECRET" }}
- name: {{ $k }}
  valueFrom: { secretKeyRef: { name: {{ include "magicdns.secretName" $ }}, key: {{ $k }} } }
{{- end }}
- name: TELEMETRY_METRICS_TOKEN
  valueFrom: { secretKeyRef: { name: {{ include "magicdns.secretName" . }}, key: TELEMETRY_METRICS_TOKEN, optional: true } }
{{- end -}}
