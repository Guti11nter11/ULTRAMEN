# 🛡️ ULTRAMEN

**Escáner de seguridad de la cadena de suministro para npm, PyPI y GitHub Actions. Funciona 100 % offline.**

> 🇬🇧 [Read in English](README.md)

ULTRAMEN detecta los ataques que llegan a un proyecto open source a través de sus
**dependencias y pipelines**, no de su propio código. No necesita cuenta, clave de
API ni conexión a internet. Analiza un repositorio típico en alrededor de un segundo
y genera informes en terminal, JSON, Markdown o **SARIF para GitHub Code Scanning**.

## Qué detecta

| Área | Ejemplos | Reglas |
|---|---|---|
| **Typosquatting** | `axois` en lugar de `axios`, `reqeusts`, `c0lorama`, `@evil/lodash` | UM101 |
| **Confusión de dependencias** | `--extra-index-url` | UM102 |
| **Orígenes inseguros** | índices y tarballs por `http://`, `--trusted-host` | UM103 |
| **Dependencias sin fijar o por URL** | `github:user/repo`, `git+https://…@main`, `*`, `latest` | UM104–UM108 |
| **Lockfiles manipulados** | registros inesperados, entradas sin `integrity` | UM106, UM107 |
| **Scripts de instalación maliciosos** | `curl … \| sh`, `eval(atob(…))`, lectura de `~/.npmrc` o `~/.ssh`, envío de `process.env` por la red | UM201–UM206 |
| **Secretos filtrados** | GitHub, npm, PyPI, AWS, Stripe, Anthropic, OpenAI, **webhooks y bots de Discord**, **bots de Telegram**, claves privadas | UM301, UM302 |
| **GitHub Actions** | inyección de scripts, "pwn requests" con `pull_request_target`, acciones sin fijar a un SHA, `write-all`, runners self-hosted en PRs | UM401–UM407 |

ULTRAMEN **sigue los hooks de instalación**: si `package.json` ejecuta
`node scripts/setup.js` en `postinstall`, también audita ese archivo. Es justo ahí
donde se esconde el malware real de npm.

> 💡 **Para comunidades sneaker:** los bots de drops, monitores de stock y cook groups
> suelen usar webhooks de Discord, bots de Telegram y paquetes de npm/PyPI poco
> conocidos. Son objetivos habituales de typosquatting y robo de tokens. ULTRAMEN
> detecta ambos casos.

## Uso rápido

```bash
pip install git+https://github.com/Guti11nter11/ULTRAMEN
ultramen scan .
ultramen check-name reqeusts --ecosystem pypi
```

La configuración de la GitHub Action, el hook de pre-commit, las supresiones
(`.ultramenignore`) y la API de Python se explican en el [README en inglés](README.md).
El catálogo completo de reglas está en [docs/RULES.md](docs/RULES.md).

## Principios

- **Offline y privado:** nada sale de tu máquina.
- **Poco ruido y buena detección:** en cada ejecución de la CI se analiza toda la librería
  estándar de Python. Su código debe dar **cero hallazgos**, y todas las claves privadas
  reales que CPython incluye en sus tests de TLS deben **detectarse**.
- **Nunca imprime secretos completos:** todo queda redactado.
- **IDs de regla estables** para usarlos en políticas de CI.

## Contribuir

¡Las contribuciones son bienvenidas! Lee [CONTRIBUTING.md](CONTRIBUTING.md). Las
vulnerabilidades del propio ULTRAMEN se reportan en privado, como indica
[SECURITY.md](SECURITY.md).

Licencia [MIT](LICENSE).
