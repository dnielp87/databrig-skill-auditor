# Databrig Skill Auditor

**Revisa antes de confiar.** Una revisión preventiva local de Agent Skills.

Los agentes de IA pueden incorporar una Skill en segundos. Esta herramienta busca facilitar la revisión de su estructura y detectar cambios que merecen atención antes de instalar o actualizar una Skill.

## ¿Qué aporta?

- Revisa metadatos, nombre, descripción e instrucciones presentes en `SKILL.md`.
- Comprueba referencias Markdown locales y advierte sobre enlaces inseguros o inexistentes.
- Detecta patrones de texto seleccionados en español e inglés que requieren revisión de seguridad humana.
- Compara versiones por reglas y cantidad de hallazgos.
- Entrega JSON con identificadores estables, severidad y líneas cuando corresponde.
- Opera localmente; no ejecuta la Skill ni usa APIs, modelos remotos o telemetría.

## Uso

Requiere Python 3.10+ y PyYAML 6. Se probó en Linux con Python 3.12.16 y PyYAML 6.0.3. La instalación inicial de la dependencia puede requerir internet, pero el escáner no llama a servicios externos.

```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python skill_auditor.py scan examples/valid-review
python skill_auditor.py scan examples/needs-review --fail-on warning
python skill_auditor.py compare examples/valid-review examples/needs-review
python -m unittest discover -s tests -v
```

Un resultado sin hallazgos **no demuestra que la Skill sea segura ni que funcione correctamente con un modelo de IA**.

## Interpretación

- `error`: problema estructural, de entrada o referencia de mayor atención.
- `warning`: revisión recomendada, incluida la presencia de una frase que podría ser legítima en su contexto.
- `runtime_behavior_tested: false`: no se evaluó el comportamiento real de un modelo.

Salida 0: sin hallazgos en el umbral de fallo configurado. Salida 1: errores (o advertencias en modo estricto). Salida 2: argumentos inválidos.

La comprobación de referencias no abre sus contenidos. No analiza scripts adjuntos, no inspecciona permisos efectivos ni hace una auditoría integral de seguridad. El análisis es complementario al [estándar Agent Skills](https://agentskills.io/specification).

Ver [reglas](RULES.md), [seguridad](SECURITY.md) y [resultados reproducibles](demo/).

## Contribuciones

Usa ejemplos sintéticos y pruebas reproducibles. No publiques información privada, credenciales, instrucciones internas ni archivos de clientes.

Desarrollado por Databrig, Chile. [databrig.cl](https://databrig.cl).

## Licencia

Código y documentación incluidos: [MIT](LICENSE). La marca Databrig no forma parte de la licencia de software.
