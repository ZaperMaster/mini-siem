# Seguridad y uso responsable

## Uso responsable

Mini-SIEM es una herramienta **defensiva**: recoge y analiza los logs de tus propios equipos para detectar
ataques. Úsala solo en redes y equipos **propios** o en los que tengas **autorización** para recoger sus
registros. Los logs pueden contener datos personales (usuarios, IPs, nombres de equipos): guárdalos y
compártelos con cuidado.

El autor no se hace responsable del uso indebido de la herramienta.

## Informar de una vulnerabilidad en Mini-SIEM

Si encuentras un fallo de seguridad **en la propia herramienta** (por ejemplo, en el panel web, la API,
los parsers de logs, la respuesta o las actualizaciones):

1. **No abras una issue pública.**
2. Usa la opción privada de GitHub: pestaña **Security → Report a vulnerability** de este repositorio.
3. Incluye los pasos para reproducirlo, la versión afectada (la muestra `python -m minisiem update --check`)
   y el impacto que crees que tiene. **No adjuntes logs reales sin anonimizar.**

Intentaré responder en un plazo de 7 días y avisarte cuando esté corregido.

## Cómo se protege

- **Panel solo local por defecto:** escucha en `127.0.0.1`. Para abrirlo a la LAN hace falta poner
  `host: 0.0.0.0` **y** una contraseña; sin contraseña, fuera del propio equipo el panel es de solo lectura.
- **Contraseña comparada en tiempo constante** (`hmac.compare_digest`) y guardada en `config.local.yaml`,
  que no se sube a git, igual que los tokens, las claves TLS y el inventario propio (`assets.local.yml`).
- **Protección CSRF:** las acciones solo aceptan JSON o una cabecera propia (obligan al navegador a pedir
  permiso CORS) y se rechazan las peticiones con un `Origin` de otro sitio.
- **Bloqueo de IPs con salvaguardas:** nunca se bloquean IPs privadas, reservadas, de la lista `allow` ni
  de equipos del inventario; hay que reescribir la IP para confirmar, el bloqueo caduca solo y el comando
  propio se ejecuta **sin shell** con la IP ya validada.
- **YAML seguro:** reglas, configuración e inventario se leen con `yaml.safe_load`.
- **Transporte cifrado:** syslog sobre TLS (RFC 5425) y el agente de Windows puede fijar el certificado
  del SIEM por su huella.
- **Actualizaciones prudentes:** solo se aplican si son un avance directo de `main` y la versión nueva pasa
  la comprobación de reglas; si no, se vuelve a la anterior.
- **Repositorio:** pruebas automáticas en Linux y Windows, análisis de código con CodeQL y Dependabot
  (alertas y actualizaciones de seguridad).

**Límites conocidos:** el panel va por HTTP sin TLS, así que la contraseña viaja en claro: úsalo solo en una
red de confianza o detrás de un proxy con HTTPS. Pensado para decenas de equipos, no miles.

## Versiones con soporte

Solo la última versión de la rama `main` (y la última publicada en **Releases**) recibe correcciones de seguridad.
