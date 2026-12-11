# 🛡️ Forensic Suite SOC — Desktop Forensic Workstation

**Suite Forense y Analizador Defensivo de Escritorio**  
Desarrollado con Python 3.11+ y PyQt6 — Arquitectura Clean + MVVM + Repository

Esta aplicación es una estación de trabajo diseñada para analistas de centros de operaciones de seguridad (SOC) e investigadores forenses, permitiéndoles escanear, analizar y reportar sobre evidencias digitales, extrayendo indicadores de compromiso y detectando anomalías o posibles ataques a través de reglas SIEM integradas.

<img width="1423" height="926" alt="Captura de pantalla 2026-12-11 002855" src="https://github.com/user-attachments/assets/d233f461-5956-4a5b-8fba-a7b005186be1" />


---

## 📖 Índice

- [🚀 Primeros Pasos](#-primeros-pasos)
- [🧱 Fase 0 — Fundamentos de ingeniería](#-fase-0--fundamentos-de-ingeniería)
- [🔐 Credenciales por Defecto](#-credenciales-por-defecto)
- [💻 Guía de Usuario por Secciones de la Aplicación](#-guía-de-usuario-por-secciones-de-la-aplicación)
  - [1. Autenticación y Perfiles](#1-autenticación-y-perfiles)
  - [2. Dashboard Ejecutivo](#2-dashboard-ejecutivo)
  - [3. Motor de Análisis y Escaneo](#3-motor-de-análisis-y-escaneo)
  - [4. Módulo de Inventario](#4-módulo-de-inventario)
  - [5. Módulo de IoCs (Indicadores de Compromiso)](#5-módulo-de-iocs-indicadores-de-compromiso)
  - [6. Módulo de Alertas SIEM](#6-módulo-de-alertas-siem)
  - [7. Módulo de Integridad de Evidencia](#7-módulo-de-integridad-de-evidencia)
  - [8. Exportación de Reportes Forenses](#8-exportación-de-reportes-forenses)
- [🏗️ Arquitectura y Estructura](#️-arquitectura-y-estructura)
- [🧰 Dependencias](#-dependencias)
- [🔒 Seguridad y Base de Datos](#-seguridad-y-base-de-datos)

---

## 🚀 Primeros Pasos

Sigue estos pasos para instalar y ejecutar la herramienta en tu entorno local:

```bash
# 1. Clonar o descargar el directorio del proyecto y entrar en él
cd forensic_suite

# 2. Crear un entorno virtual e instalar el proyecto con extras
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e ".[desktop,cli,dev]"

# 3. Generar evidencias de prueba (¡Muy recomendado para probar la app!)
# Esto creará archivos simulados con patrones maliciosos en la carpeta 'evidencias/'
python generar_evidencias_mock.py

# 4. Iniciar la aplicación
python main.py
```

## 🧱 Fase 0 — Fundamentos de ingeniería

La versión 2.0 introduce un núcleo headless (`forensic_core/`) reutilizable por
la UI, la CLI y los tests. La app de escritorio (`app/`) pasa a ser un adaptador
PyQt6.

### CLI

```bash
forensic-cli --help
forensic-cli config show
forensic-cli db status
forensic-cli db migrate --dry-run   # inspecciona sin tocar la base
forensic-cli db migrate --backup    # aplica con backup previo
```

### Perfiles de configuración

`FORENSIC_PROFILE` selecciona `dev` (por defecto), `prod` o `air-gapped`. Las
variables de entorno y el `.env` del proyecto tienen prioridad sobre el perfil.

```bash
set FORENSIC_PROFILE=air-gapped     # Windows
export FORENSIC_PROFILE=air-gapped  # Linux/macOS
```

### Corpus sintético y SBOM

```bash
python tools/gen_fixtures.py --out-dir tests/fixtures/corpus
python tools/generate_sbom.py -o sbom.json
```

### Puertas de calidad

```bash
ruff check . && ruff format --check .
mypy
bandit -r forensic_core app -c pyproject.toml -q
lint-imports importlinter.ini --no-logo
pytest
```

Más detalle: [`docs/architecture/F0_FOUNDATIONS.md`](docs/architecture/F0_FOUNDATIONS.md),
[`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) y
[`docs/adr/`](docs/adr/).

## 🔐 Credenciales por Defecto

Al abrir la aplicación por primera vez, el sistema te solicitará credenciales. Utiliza los siguientes datos de acceso por defecto:

| Campo          | Valor                           |
| -------------- | ------------------------------- |
| **Usuario**    | `61035728`                      |
| **Contraseña** | `271714`                        |
| **Rol**        | Administrador / Analista Senior |

---

## 💻 Guía de Usuario por Secciones de la Aplicación

A continuación, se detalla qué hace cada módulo de la aplicación y cómo puedes utilizarlo correctamente durante una investigación.

### 1. Autenticación y Perfiles
**¿Qué hace?** Controla el acceso a la aplicación mediante un inicio de sesión seguro.
**¿Cómo utilizarlo?**
- Ingresa tu DNI/Usuario y Contraseña en la pantalla inicial.
- Dependiendo de tu rol (Administrador, Analista Forense, Auditor), tendrás acceso a diferentes funcionalidades. Por ejemplo, solo algunos roles pueden ejecutar escaneos destructivos o exportar evidencias masivas.
- Cada inicio de sesión y cierre de sesión queda registrado en la base de datos para auditoría de la cadena de custodia.

### 2. Dashboard Ejecutivo
**¿Qué hace?** Es la pantalla principal post-login. Proporciona una vista de "pájaro" o resumen global del estado de las evidencias analizadas.
**¿Cómo utilizarlo?**
- Revisa las **tarjetas de KPIs (Key Performance Indicators)** en la parte superior para conocer rápidamente: cantidad de archivos analizados, IPs únicas encontradas, número de alertas críticas y el estado de la integridad general.
- Observa el **Gráfico de Top 10 IPs Sospechosas** para identificar rápidamente qué direcciones de red son las más recurrentes en los logs, lo que podría indicar la fuente de un ataque.
- Analiza el **Gráfico Circular (Pie Chart)** para entender la distribución de alertas por su severidad (Crítica, Alta, Media, Baja).

### 3. Motor de Análisis y Escaneo
**¿Qué hace?** Es el núcleo de la aplicación. Escanea de manera recursiva un directorio de evidencias, extrae información, calcula hashes y aplica reglas SIEM para detectar ataques.
**¿Cómo utilizarlo?**
- Haz clic en el botón de **Iniciar Escaneo** (o similar, ubicado en el menú principal o dashboard).
- Selecciona la carpeta `evidencias/` (o la carpeta que contenga los logs a analizar).
- El escaneo se realiza en segundo plano (Worker `QThread`), por lo que la interfaz no se congelará. Puedes seguir navegando mientras se procesan los archivos.
- El motor buscará ataques como: SSH Brute Force, SQLi (Inyección SQL), intentos de escalación de privilegios, reconocimiento de red, etc.

### 4. Módulo de Inventario
**¿Qué hace?** Actúa como un gestor de archivos especializado para el perito forense. Muestra todo lo que se ha encontrado en la carpeta de evidencia.
**¿Cómo utilizarlo?**
- Navega a la pestaña de "Inventario".
- Verás una tabla con el nombre del archivo, su extensión, tamaño, fecha de modificación y su Hash SHA-256 (vital para garantizar que el archivo no ha sido modificado).
- Puedes **ordenar y filtrar** las columnas para encontrar archivos inusualmente grandes, extensiones sospechosas (ej. `.exe`, `.sh` en lugares indebidos) o archivos modificados en fechas clave del incidente.

### 5. Módulo de IoCs (Indicadores de Compromiso)
**¿Qué hace?** Agrupa e indexa todas las entidades técnicas (Direcciones IP, Correos Electrónicos, URLs) encontradas dentro del texto de las evidencias.
**¿Cómo utilizarlo?**
- Al entrar en este módulo, verás diferentes pestañas o secciones para IPs, Emails y URLs.
- Cada entrada muestra la **frecuencia**, es decir, cuántas veces apareció ese indicador.
- Úsalo para identificar correos de phishing involucrados, servidores de Comando y Control (C2) contactados mediante IPs/URLs y extraer listas de bloqueos para tu firewall.

### 6. Módulo de Alertas SIEM
**¿Qué hace?** Muestra las detecciones de comportamiento malicioso que el motor de reglas identificó durante el escaneo.
**¿Cómo utilizarlo?**
- Dirígete a la vista de "Alertas".
- Encontrarás una tabla con el evento detectado, la regla que se disparó (ej. `[R001] SSH Brute Force`), la severidad y exactamente en qué línea y archivo ocurrió.
- Utiliza los filtros para revisar primero las alertas **"Críticas"** y **"Altas"**.
- Da doble clic (o selecciona) una alerta para ver más detalles y comenzar a construir la narrativa del ataque.

### 7. Módulo de Integridad de Evidencia
**¿Qué hace?** Garantiza que la evidencia digital es admisible en un proceso legal o auditoría, verificando que nada se alteró desde su recolección.
**¿Cómo utilizarlo?**
- Esta sección te permite comparar los hashes calculados de los archivos analizados contra un manifiesto guardado previamente.
- Si un archivo es modificado por un malware o por error humano después de la recolección, el hash cambiará y este módulo te alertará sobre la **pérdida de integridad** en la cadena de custodia.

### 8. Exportación de Reportes Forenses
**¿Qué hace?** Genera los entregables técnicos finales para los directivos o equipos legales.
**¿Cómo utilizarlo?**
- Accede a la opción de "Exportar" en el menú o barra de herramientas.
- La aplicación generará 4 archivos en la carpeta `exports/`:
  1. `inventario.csv`: Resumen de todos los archivos encontrados y sus metadatos.
  2. `indicadores.txt`: Lista plana de IPs, correos y URLs (lista lista para importar en un firewall/SIEM corporativo).
  3. `alertas.csv`: Detalle de todos los ataques detectados y su línea de origen.
  4. `manifiesto_hashes.csv`: El documento formal con el SHA-256 de cada evidencia recolectada, necesario para la cadena de custodia.

---

## 🏗️ Arquitectura y Estructura

La aplicación está construida utilizando **Clean Architecture** junto con los patrones **MVVM (Model-View-ViewModel)** y **Repository**.

```
UI (PyQt6) → Controllers → Services → Repositories → SQLite
```

### Estructura del Proyecto

```text
forensic_suite/
├── main.py                     # Punto de entrada de la aplicación
├── requirements.txt            # Lista de librerías requeridas
├── generar_evidencias_mock.py  # Generador automático de logs de prueba maliciosos
├── .env                        # Variables de entorno y configuración sensible
├── app/                        # Carpeta principal del código fuente de la aplicación
│   ├── controllers/            # Intermediarios que conectan la UI con la lógica de negocio (Patrón MVVM)
│   ├── core/                   # Configuraciones globales, constantes, sistema de logs interno y excepciones
│   ├── models/                 # Definición de estructuras de datos, Dataclasses y entidades de dominio
│   ├── repositories/           # Capa de persistencia, maneja todas las consultas (CRUD) hacia SQLite
│   ├── services/               # Algoritmos principales, reglas SIEM y lógica de análisis forense pesado
│   ├── ui/                     # Todo lo relacionado a la Interfaz Gráfica de Usuario (GUI)
│   │   ├── components/         # Elementos visuales reutilizables (widgets personalizados, tablas)
│   │   ├── dialogs/            # Ventanas modales, diálogos de confirmación y pop-ups
│   │   ├── themes/             # Hojas de estilo (QSS) para los temas visuales (dark, light, navy)
│   │   └── views/              # Ventanas y pestañas principales (Dashboard, Inventario, IoCs, Alertas)
│   └── workers/                # Procesos en hilos secundarios (QThread) para evitar que la UI se congele
├── assets/                     # Recursos estáticos multimedia de la aplicación
│   └── icons/                  # Iconografía e imágenes vectoriales/PNG para la interfaz
├── data/                       # Directorio de almacenamiento de persistencia local
│   └── forensic_suite.db       # Base de datos SQLite relacional (creada automáticamente en el primer uso)
├── evidencias/                 # Directorio de entrada (Input). Aquí debes colocar los archivos a analizar
├── exports/                    # Directorio de salida (Output). Aquí se guardan los reportes y entregables
└── logs/                       # Archivos de registro de depuración (Logs técnicos de la ejecución de la app)
```

### Temas Visuales
Puedes cambiar el aspecto de la aplicación a través del menú de opciones:
- 🌑 **Dark** — Carbón + Cian eléctrico (Ideal para SOC nocturno, menor fatiga visual).
- ☀️ **Light** — Blanco corporativo + Azul institucional (Para entornos de oficina iluminados).
- 🌊 **Navy** — Azul marino + Verde menta (Estilo Cyber Defense moderno).

---

## 🧰 Dependencias

El sistema utiliza las siguientes librerías de terceros (instalables vía `pip`):

- `PyQt6>=6.6.0`: Framework principal para la interfaz gráfica.
- `matplotlib>=3.8.0`: Generación de gráficos y dashboards estadísticos.
- `seaborn>=0.13.0`: Estilos visuales avanzados para los gráficos.
- `bcrypt>=4.1.0`: Algoritmo de hash criptográfico seguro para contraseñas.
- `python-dotenv>=1.0.0`: Carga de configuración desde el archivo `.env`.
- `pydantic>=2.5.0`: Validación robusta de estructuras de datos.
- `Pygments>=2.17.0`: Resaltado de sintaxis si se incluye visualización de código/logs.

> Las librerías de trabajo forense (`sqlite3`, `pathlib`, `re`, `csv`, `hashlib`, `collections`) aprovechan al máximo la librería estándar de Python.

---

## 🔒 Seguridad y Base de Datos

### Seguridad de la Aplicación
- Contraseñas protegidas en BD usando **hash SHA-256 + salt aleatorio de 32 bytes**.
- Control estricto de **permisos por rol** en memoria.
- No se almacenan contraseñas en texto plano ni en logs.
- La base de datos incluye una tabla de `auditoria_sesiones` que registra inmutables los inicios de sesión.

### Base de Datos (SQLite)
La persistencia de datos utiliza un esquema relacional normalizado con 8 tablas interconectadas:
- `roles` → `usuarios` → `auditoria_sesiones`  
- `lotes_analisis` → `archivos_inventario` → `indicadores_ioc`  
- `eventos_alertas`
- `hashes_integridad`
- `app_settings`

---

*Desarrollado para el Laboratorio Integrador: Analizador Defensivo — Curso Python Ciberseguridad 2026*
