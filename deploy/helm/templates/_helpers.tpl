{{- define "niyam.port" -}}
{{- if eq .Values.profile "control" -}}9090{{- else if eq .Values.profile "safety-server" -}}8443{{- else -}}8080{{- end -}}
{{- end -}}
{{- define "niyam.configPath" -}}
{{- if .Values.configPathOverride -}}{{ .Values.configPathOverride }}{{- else if .Values.config -}}/etc/niyam/config.toml{{- else -}}/etc/niyam/profiles/{{ .Values.profile }}.toml{{- end -}}
{{- end -}}
