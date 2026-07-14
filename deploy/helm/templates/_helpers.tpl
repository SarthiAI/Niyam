{{- define "niyam.port" -}}
{{- if eq .Values.profile "control" -}}9090{{- else -}}8080{{- end -}}
{{- end -}}
{{- define "niyam.configPath" -}}
{{- if .Values.config -}}/etc/niyam/config.toml{{- else -}}/etc/niyam/profiles/{{ .Values.profile }}.toml{{- end -}}
{{- end -}}
