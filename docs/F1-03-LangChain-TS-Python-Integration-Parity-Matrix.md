# F1-03 - Matriz de Parity de Integraciones LangChain TS vs Python

## Objetivo

Definir la parity operativa entre las integraciones LangChain de TypeScript y Python, mas alla de la parity del SDK core.

Esta matriz responde cuatro preguntas:

1. Que significa parity de integracion en este repositorio.
2. Que capacidades ya estan alineadas entre TS y Python.
3. Que gaps siguen abiertos en README, ejemplos y observabilidad.
4. Que calidad minima debe mantenerse para considerar ambas integraciones en parity sostenida.

---

## Alcance de parity

La parity de integracion se define en cinco dimensiones:

1. **Parity de API publica**
   Ambas integraciones deben exponer factories, helpers de contexto y tools equivalentes aunque respeten modismos del lenguaje.

2. **Parity de seguridad por defecto**
   Las exposiciones sensibles deben ser opt-in y la validacion de destinos HTTP debe comportarse de forma equivalente.

3. **Parity de observabilidad**
   Ambas integraciones deben emitir eventos saneados, permitir fan-out de handlers y soportar logging estructurado sin exponer secretos.

4. **Parity de ejemplos y operacion**
   Cada integracion debe tener ejemplos base, ejemplos de observabilidad y una receta mas cercana a produccion.

5. **Parity documental**
   README, docs de diseno y ejemplos deben describir capacidades equivalentes y dejar claros los gaps restantes.

---

## Referencias canonicas

- TS package: `integrations/langchain/`
- Python package: `integrations/langchain-python/`
- Diseno Python: `docs/archive/F1-03-LangChain-Python-Integration-Design.md`
- Parity SDK core: `docs/F2-01-TS-Python-Parity-Matrix.md`

---

## Matriz actual

| Area | TypeScript | Python | Estado | Notas |
|---|---|---|---|---|
| Factory principal | `createAgentDidIntegration(...)` | `create_agent_did_langchain_integration(...)` | ✅ | Family parity mantenida. |
| Snapshot de identidad | `buildAgentDidIdentitySnapshot(...)` | `build_agent_did_identity_snapshot(...)` | ✅ | Campos equivalentes. |
| Inyeccion de contexto | `createAgentDidMiddleware(...)` + `buildAgentDidSystemPrompt(...)` | `compose_system_prompt(...)` + bundle method | ✅ | Diferente forma, mismo objetivo. |
| Tools basicas | identidad actual, resolve DID, verify signature | identidad actual, resolve DID, verify signature | ✅ | Parity funcional. |
| Tools sensibles opt-in | sign payload, sign HTTP, rotate key, history | sign payload, sign HTTP, rotate key, history | ✅ | Defaults endurecidos y alineados. |
| Seguridad HTTP | esquema valido, sin credenciales embebidas, bloqueo loopback/privado por defecto | esquema valido, sin credenciales embebidas, bloqueo loopback/privado por defecto | ✅ | TS alineado con Python. |
| Propagacion `http_security` al SDK | Validates the target in the tool and passes `httpSecurity: { allowPrivateTargets }` to the SDK `signHttpRequest` | Validates the target in the tool and passes `HttpTargetValidationOptions` to the SDK via `http_security` | ✅ | Both pass the same target policy to the SDK, so `allowPrivateNetworkTargets` / `allow_private_network_targets` reaches the SDK check (aligned on 2026-11-12). |
| Callback de observabilidad | `observabilityHandler` | `observability_handler` | ✅ | Eventos saneados en ambos paquetes. |
| Fan-out de handlers | `composeEventHandlers(...)` | `compose_event_handlers(...)` | ✅ | Vendor-neutral. |
| Logging JSON | `createJsonLoggerEventHandler(...)` | `create_json_logger_event_handler(...)` | ✅ | Misma estrategia de saneamiento. |
| Serializacion de eventos | `serializeObservabilityEvent(...)` | `serialize_observability_event(...)` | ✅ | Misma forma conceptual. |
| Ejemplo base | `agentDidLangChain.example.js` | `agent_did_langchain_example.py` | ✅ | Ambos muestran create_agent/createAgent + tools y aclaran que el quickstart local usa bootstrap del controller web-native; la publicacion hospedada de `did:webvh` queda como concern aparte de despliegue. |
| Ejemplo de observabilidad | `agentDidLangChain.observability.example.js` | `agent_did_langchain_observability_example.py` | ✅ | Parity operativa minima lograda. |
| Receta tipo produccion | `agentDidLangChain.productionRecipe.example.js` | `agent_did_langchain_production_recipe_example.py` | ✅ | Ambos usan guardas de entorno. |
| Demo integrado `did:wba` | `agentDidLangChain.didWbaDemo.example.js` | `agent_did_langchain_did_wba_demo.py` | ✅ | Ambos muestran runtime `did:wba`, partner remoto `did:wba`, `createAgent`/`create_agent` local y firma HTTP verificable sin credenciales externas. Los DID documents de demo declaran las claves de firma en `assertionMethod` para cumplir el binding de relaciones de verificacion del SDK. |
| Smoke cross-package `did:wba` | `npm run smoke:langchain-didwba` ejecuta el demo JavaScript publicado y valida su contrato JSON. | El mismo comando ejecuta el demo Python publicado y valida su contrato JSON en la misma corrida. | ✅ | Este smoke es gate de parity operativa entre ambos demos, no solo una conveniencia local. |
| Metadata de release candidate | `@agentdid/langchain@1.0.0-rc.4` y peer `@agentdid/sdk@1.0.0-rc.4` | `agent-did-langchain==1.0.0rc4` y `agent-did-sdk==1.0.0rc4` | ✅ | La parity de publicacion usa normalizacion nativa por ecosistema sin cambiar el contrato funcional entre TS y Python. |
| Integracion LangSmith dedicada | `createLangSmithRunTree(...)` + `createLangSmithEventHandler(...)` | Adapter dedicado disponible | ✅ | Ambos paquetes exponen adaptador dedicado sin cambiar la factory principal. |
| Profundidad de suite automatizada | tests funcionales, seguridad y observabilidad | tests funcionales, seguridad, observabilidad y modulos internos | ⚠️ | Python sigue mas granular. |

---

## Quality Gates para parity de integracion

### TypeScript

1. `npm --prefix integrations/langchain test`
2. Ejemplos nuevos deben mantener guardas para no requerir credenciales accidentalmente.
3. Los eventos de observabilidad deben seguir saliendo saneados.

### Python

1. `python -m pytest integrations/langchain-python/tests -q`
2. `python -m ruff check integrations/langchain-python/src integrations/langchain-python/tests integrations/langchain-python/examples`
3. `python -m mypy integrations/langchain-python/src`

### Cross-integration

1. README de TS y Python deben describir el mismo modelo conceptual.
2. Los defaults de seguridad deben seguir alineados.
3. La taxonomia de eventos de observabilidad debe seguir equivalente.
4. Si se agrega un demo integrado relevante en una integracion, la otra debe ofrecer un demo equivalente o documentar explicitamente la divergencia.
5. Si cambia el contrato de salida o la ruta de ejecucion del demo integrado `did:wba`, el smoke cross-package y el walkthrough canonico deben actualizarse en el mismo cambio.

---

## Estado actual

### Logrado

1. Ya existe parity funcional de tools principales.
2. TS y Python comparten defaults de seguridad mas coherentes.
3. TS ya tiene observabilidad callback/logger saneada equivalente en intencion a Python.
4. TS ya tiene ejemplos adicionales para observabilidad y receta de produccion.
5. README y ejemplos de TS quedan alineados con la narrativa de Python.
6. TS y Python ya exponen demos integrados equivalentes para el flujo `did:wba` con resolucion web y firma HTTP verificable.
7. El repositorio ya tiene un smoke cross-package que ejecuta ambos demos y valida su contrato operativo compartido.

### Gaps abiertos no bloqueantes

1. Python mantiene una modularizacion interna mas fina que TS.
2. La suite TS aun es menos granular que la suite Python.

---

## Definicion de Done

La parity de integraciones LangChain TS vs Python se considera mantenida cuando:

1. Esta matriz sigue siendo correcta.
2. README y ejemplos de ambos paquetes describen capacidades equivalentes.
3. Los defaults de seguridad permanecen opt-in y alineados.
4. La observabilidad sigue saneando payloads, firmas, cuerpos HTTP y headers sensibles.
5. Nuevas capacidades de una integracion se portan a la otra o se documentan como excepcion explicita.

---

## Changelog

| Fecha | Cambio |
|-------|--------|
| 2026-12-19 | `1.0.0` publicado en npm y PyPI: los README de LangChain JS y Python instalan la version estable (`npm install @agentdid/langchain`, `pip install agent-did-langchain==1.0.0`) en lugar del canal RC. Sin cambios de codigo; la paridad no cambia. |
| 2026-12-19 | Metadata movida al release estable `1.0.0`: LangChain JS queda en `1.0.0` con `@agentdid/sdk` `1.0.0` como peer, y LangChain Python en `1.0.0` con `agent-did-sdk==1.0.0` y clasificador `Development Status :: 5 - Production/Stable`. La superficie de integracion y la paridad no cambian. |
| 2026-11-16 | La demo did:wba de LangChain Python importa `encode_public_key_multibase` desde `agent_did_sdk` en lugar del submódulo interno `agent_did_sdk.crypto.multibase`; `scripts/check-public-api-imports.js` comprueba que integraciones y ejemplos usan solo los puntos de entrada de los SDK (docs/DEPRECATION-POLICY.md, "Public API Contract"). Sin cambio en la superficie de la integración; paridad sin cambios. |
| 2026-11-14 | LangChain TS y Python validan el destino de `sign_http_request` con la politica del SDK (`validateHttpTarget` / `validate_http_target`, opcion `allowPrivateTargets`) y sanean la observabilidad con `sanitizeObservabilityAttributes` / `sanitize_observability_attributes` del SDK; se borran las copias propias. Mismo formato de redaccion en ambos (`{redacted: true, length}`, tambien para headers); LangChain JS deja de exportar `REDACTED_VALUE`. Parity mantenida. |
| 2026-11-14 | LangChain JS dependencias menores (#237): `@langchain/core` 1.3.7 y `langchain` 1.6.4 en el lockfile, `langsmith` `^0.12.0`. Sin cambio de tools ni de API; parity mantenida. |
| 2026-11-12 | `resolveDid` / `resolve_did` y `verifySignatures` / `verify_signatures` pasan a ser opt-in en LangChain TS y Python (el modelo elegia que DID resolver y, con un resolver HTTP, provocaba peticiones salientes). Tests, demos `did:wba` y README activan ambas tools de forma explicita y recomiendan `allowedHosts` en el resolver. Parity mantenida. |
| 2026-11-12 | LangChain JS pasa a `zod` `^4.6.7` (corrige GHSA-mrhx-c7xc-m3w5 de zod 3) y a Jest 30; sin cambios en la superficie de tools ni en Python. |
| 2026-11-12 | LangChain TS y Python firman con la primera clave activa de `assertionMethod` (`getActiveSigningKeyId` / `get_active_signing_key_id`), la relacion que exige el verificador, en lugar de `authentication[0]`. Parity mantenida. |
| 2026-11-12 | LangChain TS y Python firman payloads y requests HTTP con el `signer` externo del runtime identity (KMS, HSM) cuando existe, y `rotate_key` lo rechaza para ese agente. Tests `externalSigner` / `test_external_signer` en ambos paquetes. Parity mantenida. |
| 2026-11-05 | El demo y el test `did:wba` de LangChain TS encolan una respuesta final del modelo, porque el `fakeModel` de `@langchain/core` mas reciente falla cuando se agota la cola. Solo fixtures de test; sin cambios en la superficie publica ni en la parity con Python. |
| 2026-11-04 | LangChain Python README quickstart now imports `LocalKeySigner` (the snippet used it without importing it). Documentation only; no change to the integration surface. |
| 2026-11-04 | M-09: LangChain TS and Python examples and tests create identities with an Ed25519 `LocalKeySigner` controller (`controllerSigner` / `controller_signer`) instead of an EVM wallet or address. No change to the integration surface; see `sdk/MIGRATION-1.0-rc.3-to-rc.4.md`. |
| 2026-11-04 | RC metadata moved to the `1.0.0rc4` release train (npm `1.0.0-rc.4`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-03 | Las tools ahora resuelven, verifican y rotan a traves de `agentIdentity.client` (`AgentDidClient`) en lugar de la API estatica `AgentIdentity`, ya obsoleta, en TS y Python por igual. Una identidad sin client explicito usa el client por defecto: sin cambios en la superficie publica ni en la parity. |
| 2026-11-03 | Metadata de release candidate movida al tren `1.0.0-rc.3` / `1.0.0rc3`: LangChain JS queda en `1.0.0-rc.3` con peer `@agentdid/sdk@1.0.0-rc.3` y LangChain Python en `1.0.0rc3` con `agent-did-sdk==1.0.0rc3`. Los tests de ambas integraciones pasan sin cambios contra el SDK rc.3. Sin cambios funcionales en la integracion. |
| 2026-11-02 | Metadata de release candidate movida al tren de seguridad `1.0.0-rc.2` / `1.0.0rc2` ([GHSA-g97p-4qrw-9hvf](https://github.com/edisonduran/agent-did/security/advisories/GHSA-g97p-4qrw-9hvf)): LangChain JS queda en `1.0.0-rc.2` con peer `@agentdid/sdk@1.0.0-rc.2` y LangChain Python en `1.0.0rc2` con `agent-did-sdk==1.0.0rc2`. Sin cambios funcionales en la integracion. |
| 2026-11-01 | El README de LangChain JS indica Node.js 22+, en linea con `engines.node`. Solo documentacion; sin cambios en la API publica. |
| 2026-11-01 | El `package.json` de LangChain JS declara `repository` (con `directory`), `homepage` y `bugs`, necesarios para la procedencia de npm con trusted publishing. Sin cambios en la API publica. |
| 2026-11-01 | LangChain JS declara `engines.node >=22.0.0`: Node 18/20 estan en fin de vida y no recibieron los parches de seguridad de Node.js de octubre de 2026. Sin cambios en la API publica ni en la parity funcional con Python. |
| 2026-11-01 | El adaptador LangSmith de LangChain Python ya no duplica child runs con `langsmith>=0.14`, que agrega el hijo dentro de `RunTree.create_child`. Queda alineado con el adaptador TS (un child run por evento). Sin cambios en la API publica. |
| 2026-05-08 | Se agrego una fila de parity para la metadata de release candidate: LangChain JS queda en `1.0.0-rc.1` con peer `@agentdid/sdk@1.0.0-rc.1`, mientras LangChain Python queda en `1.0.0rc1` con dependencia `agent-did-sdk==1.0.0rc1`. La divergencia de formato es solo normalizacion por ecosistema. |
| 2026-11-12 | Los tests de LangChain JS dejan de pasar la opcion `network` a `AgentIdentity`, eliminada junto con el perfil legacy `did:agent` en ambos SDKs. Solo tests; sin cambios en la superficie de la integracion ni en la parity con Python. |
| 2026-11-12 | LangChain JS: `allowPrivateNetworkTargets` llega a la politica de destinos del SDK (`httpSecurity`) y el filtro IPv6 se ejecuta (`URL.hostname` conserva los corchetes). Python ya pasaba `http_security` y rechazaba IPv6 privado; la parity de la herramienta `sign_http_request` queda alineada y cubierta por tests en ambos paquetes. |
| 2026-11-12 | El demo y el test `did:wba` de LangChain Python codifican la clave publica Ed25519 como multibase base58btc (`encode_public_key_multibase`) en lugar de `z` + hex, una forma que el SDK ya no decodifica. Solo fixtures; sin cambios en la superficie de la integracion ni en la parity con TS. |
| 2026-11-12 | Metadata de release candidate movida al tren `1.0.0-rc.5` / `1.0.0rc5`: LangChain JS queda en `1.0.0-rc.5` con `@agentdid/sdk@1.0.0-rc.5` y LangChain Python en `1.0.0rc5` con `agent-did-sdk==1.0.0rc5`. Sin cambios funcionales en la integracion. |
| 2026-11-12 | `sign_http_request` de LangChain Python lanza `ValueError` si la identidad no tiene una clave de autenticacion activa, porque el SDK ahora exige el id del metodo de verificacion; el demo `did:wba` ordena sus imports. Correccion de tipos y lint; sin otros cambios en la superficie de la integracion. |
| 2026-11-15 | Los demos y tests `did:wba` de LangChain JS y Python declaran sus metodos de verificacion como `Multikey` (ADR-006 D-8b), el tipo que ambos SDKs escriben desde rc.5. La superficie de la integracion no cambia y la paridad se mantiene. |
| 2026-11-15 | Las herramientas `signHttpRequest` / `sign_http_request` de ambos paquetes devuelven el DID en la cabecera `Agent-DID` (`sig1="<did>"`) en lugar de `Signature-Agent` (ADR-006 D-8a), porque firman con el SDK. El test de LangChain Python comprueba la nueva cabecera. La superficie de la integracion no cambia y la paridad se mantiene. |
| 2026-05-08 | README de LangChain JS refrescado para dejar explicito que el flujo local usa bootstrap del controller web-native y que la publicacion hospedada de `did:webvh` es un concern separado. La matriz mantiene parity con Python sobre ese modelo conceptual. |
| 2026-05-04 | Los demos integrados `did:wba` TS/Python ahora declaran `assertionMethod` en los DID documents usados para firma HTTP, manteniendo parity con el enforcement de key purpose binding del SDK. |
| 2026-03-31 | Rename del repositorio a `agent-did` y normalizacion de metadata publica para LangChain TS/Python: URLs de GitHub, referencias de instalacion y ejemplos activos alineados con `@agentdid/sdk` y `@agentdid/langchain`. Sin cambios en la API publica ni en la parity funcional. |
| 2026-03-22 | Se agregaron demos integrados `did:wba` equivalentes para LangChain TS y Python, junto con cobertura automatizada y referencias en README. La parity de ejemplos operativos se mantiene. |
| 2026-03-22 | Licencia del repositorio migrada de MIT a Apache-2.0. Actualizado `package.json` (langchain TS) y `pyproject.toml` (langchain-python). Sin cambios funcionales en la superficie de integración. |
| 2026-03-22 | Rename de scope npm: `@agent-did/langchain` → `@agentdid/langchain` y `@agent-did/sdk` → `@agentdid/sdk` para alinear con la organización npm `@agentdid`. Sin cambios en la API pública ni en la lógica funcional. |