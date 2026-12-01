# Cómo funciona el backend de Nuvyru (y cómo montarlo)

## 1. Las piezas
| Pieza | Qué es | Dónde vive |
|---|---|---|
| **Frontend** | Lo que ve la gente (`index.html`). Solo dibuja pantallas y pide datos. | GitHub Pages |
| **Worker** | Un programa pequeño en la nube (`worker/src/index.js`). Recibe peticiones, comprueba quién eres, aplica las reglas y habla con la base de datos. | Cloudflare Workers |
| **D1** | La base de datos (tablas `nv_*`): usuarios, publicaciones, mascotas… | Cloudflare D1 |

Regla de oro: **el frontend nunca decide nada importante**. Si el navegador dijera "mi huevo ya eclosionó", el Worker lo ignoraría: la hora y las reglas son del servidor.

## 2. Qué pasa cuando pulsas «Alimentar»
1. El navegador envía `POST /api/pet/care {"action":"feed"}` con tu token de sesión.
2. El Worker busca tu sesión en D1 (si no existe → 401).
3. Carga tu mascota, comprueba que ya eclosionó, que no esté en modo descanso y que pasaron 30 min desde la última comida (si no → 429 con el tiempo que falta).
4. Calcula energía, alegría y XP (con el tope de 60 XP al día) y lo guarda en D1.
5. Devuelve el estado nuevo y el navegador lo dibuja.

## 3. Montarlo paso a paso
Necesitas Node.js y una cuenta de Cloudflare. Todo se hace dentro de la carpeta `worker/`.
1. `npx wrangler login` → se abre el navegador, autoriza.
2. `npx wrangler d1 list` → copia el **nombre** y el **id** de tu D1.
3. Abre `wrangler.toml` y reemplaza `PENDIENTE` (nombre e id). Cambia `ALLOWED_ORIGIN` por tu dominio de GitHub Pages (ej. `https://usuario.github.io`, sin barra final ni nombre del repositorio).
4. Crea las tablas: `npx wrangler d1 execute NOMBRE_DB --remote --file=./schema.sql`
   (usa `IF NOT EXISTS`: puedes repetirlo sin borrar nada. **Repítelo ahora** para añadir la tabla `nv_pets`).
5. `npx wrangler deploy` → te da una URL `https://nuvyru-api.XXXX.workers.dev`.
6. Pega esa URL en `assets/config.js` y sube todo a GitHub.
7. Comprueba: abre `TU_URL/api/health` → debe verse `{"ok":true,"service":"nuvyru-api","db":true}`.

## 4. Probar sin el frontend
```
curl TU_URL/api/health
curl -X POST TU_URL/api/auth/register -H "Content-Type: application/json" \
  -d '{"username":"prueba","display_name":"Prueba","password":"contraseña123","birth_year":2000}'
# copia el "token" de la respuesta:
curl TU_URL/api/pet -H "Authorization: Bearer TOKEN"
curl -X POST TU_URL/api/pet/request -H "Authorization: Bearer TOKEN"
```

## 5. Ver y arreglar datos
- Ver mascotas: `npx wrangler d1 execute NOMBRE_DB --remote --command "SELECT user_id,status,species,name,xp,hatch_at FROM nv_pets"`
- Ver el log en vivo: `npx wrangler tail`
- Para probar la eclosión sin esperar 4 h (solo en tu pruebas): `UPDATE nv_pets SET hatch_at=0 WHERE user_id='ID'`

## 6. Cada vez que cambies el código
`cd worker && npx wrangler deploy`. Si cambió `schema.sql`, ejecútalo otra vez (paso 4).

## 7. Errores típicos
| Síntoma | Causa | Solución |
|---|---|---|
| El navegador dice "No se pudo conectar con el servidor" | CORS o URL mal | `ALLOWED_ORIGIN` debe ser exactamente el dominio de la web; revisa `assets/config.js` |
| `503 no_db` | D1 no enlazada | Revisa `database_id` en `wrangler.toml` y vuelve a hacer deploy |
| `401` al abrir la app | Token caducado (30 días) | Inicia sesión otra vez |
| `no such table: nv_pets` | Falta ejecutar `schema.sql` | Paso 4 |
| `429 rate_limited` | Límite anti-abuso | Espera unos minutos |

## 8. Seguridad
- Las contraseñas se guardan con PBKDF2 + sal; nunca en texto plano.
- Claves futuras (Orya AI, video LIVE): `npx wrangler secret put NOMBRE`. **Nunca** en archivos de GitHub.
- No subas `.dev.vars` ni archivos con claves.

## 9. Reglas de las mascotas (todas en el servidor)
- Solicitud → huevo; **eclosiona a las 4 h** (`hatch_at` guardado al pedirlo). Especie al azar entre 4.
- Cuidado: alimentar (30 min de espera), jugar (20), descansar (60), mimar (10).
- Máximo **60 XP al día**: sin presión de entrar a diario. Etapas: Cría → Joven (100 XP) → Adulto (300 XP).
- Energía y alegría bajan despacio pero **nunca de 30**; no hay pérdida de progreso ni la mascota se escapa.
- **Modo descanso:** pausa el cuidado y el desgaste.
- Accesorios: Gorro (cría), Gafas (joven), Bufanda (adulto).

## 10. Fotos y videos (R2)
1. Activa R2 en tu cuenta: dash.cloudflare.com → **R2 Object Storage** → activar (puede pedir una tarjeta; el plan gratuito incluye 10 GB y no cobra por la descarga).
2. Crea el almacenamiento: `npx wrangler r2 bucket create nuvyru-media`
3. `wrangler.toml` ya trae el bloque `[[r2_buckets]]`.
4. Vuelve a ejecutar `schema.sql` (añade las tablas de medios y perfiles) y haz `npx wrangler deploy`.
5. `/api/health` debe mostrar `"storage":true`.

Límites: fotos 8 MB (la app las reduce antes de subirlas), videos 100 MB. Se comprueba el contenido real del archivo, no solo su extensión.
Los archivos se sirven por una dirección con un identificador imposible de adivinar; quien no tenga ese enlace no puede verlos.

## 11. Denuncias, bloqueos y ajustes
**Bloqueos:** quien bloquea y la persona bloqueada dejan de verse en inicio, búsqueda, explorar, videos y perfiles. No se avisa a nadie.
**Denuncias:** se guardan en la tabla `nv_reports`. La otra persona nunca recibe aviso. Las de seguridad (peligro para menores, autolesión, violencia) quedan con `priority = 1`. Todavía no hay panel de moderación: las revisa quien administra, con estos comandos (en la carpeta `worker`):

Ver las denuncias abiertas, las prioritarias primero:
```
npx wrangler d1 execute orya-db --remote --command "SELECT r.id, r.priority, r.target_type, r.reason, r.details, datetime(r.created_at/1000,'unixepoch') AS fecha, r.target_id FROM nv_reports r WHERE r.status='open' ORDER BY r.priority DESC, r.created_at LIMIT 20"
```
Ver la publicación denunciada:
```
npx wrangler d1 execute orya-db --remote --command "SELECT p.id, u.username, p.body FROM nv_posts p JOIN nv_users u ON u.id=p.user_id WHERE p.id='ID_DE_LA_PUBLICACION'"
```
Quitar una publicación (y sus likes y guardados):
```
npx wrangler d1 execute orya-db --remote --command "DELETE FROM nv_likes WHERE post_id='ID'; DELETE FROM nv_saves WHERE post_id='ID'; DELETE FROM nv_post_media WHERE post_id='ID'; DELETE FROM nv_posts WHERE id='ID'"
```
Marcar una denuncia como resuelta:
```
npx wrangler d1 execute orya-db --remote --command "UPDATE nv_reports SET status='resuelta' WHERE id='ID_DE_LA_DENUNCIA'"
```
Si una denuncia habla de un menor en peligro inmediato, contacta a las autoridades de tu país; no esperes a revisarla aquí.

**Importante antes de abrir la app al público:** hace falta una persona que revise las denuncias con regularidad y un panel para hacerlo sin comandos (lo siguiente a construir).

## 12. Historias y destacadas
- Duran **24 horas**; pueden ser foto, video o texto sobre un color, públicas o solo para ti.
- Mientras no existan los seguidores, las historias públicas de todos aparecen en el inicio (sin las de cuentas bloqueadas). Con los seguidores se filtrarán por ellos.
- Reacciones (❤️ 😂 😮 😢 🔥 👏, una por persona) y respuestas: las ve solo quien publicó la historia, junto con la lista de quién la vio. Las respuestas pasarán a mensajes directos cuando existan.
- **Destacadas:** colecciones de tus historias que se conservan en tu perfil aunque caduquen. Las ve cualquiera que vea tu perfil.
- Archivo: tus historias caducadas se guardan 30 días; pasado ese tiempo se borran (y su archivo), salvo las que estén en una destacada.
- Borrar una historia elimina sus vistas, reacciones, respuestas y su foto o video. Borrar tu cuenta lo elimina todo.

## 13. Seguidores, cuentas privadas, comentarios, mensajes y rachas
**Seguidores.** Seguir a una cuenta pública es inmediato; a una privada crea una *solicitud* que la otra persona acepta o rechaza. Una cuenta privada solo muestra sus publicaciones, historias, destacadas y listas a quienes la siguen. Al volver pública una cuenta, sus solicitudes pendientes se aceptan. Bloquear corta el seguimiento y las rachas en ambos sentidos. El inicio "Siguiendo" y las historias muestran solo lo de las personas que sigues.

**Protección de menores (según el año de nacimiento).**
- Menores de 16: cuenta **privada** por defecto y no pueden hacerla pública.
- Menores de 18: solo reciben mensajes de personas **a las que ellos siguen**. Una persona adulta no puede escribirles si no la siguen.
- Cualquier persona puede elegir recibir mensajes de: todos, solo de quien sigue, o nadie.

**Comentarios.** Hasta 300 caracteres, con respuestas de un solo nivel y me gusta. Quien publica puede borrar cualquier comentario de su publicación. Las denuncias de comentarios van a la tabla `nv_comment_reports`.

**Mensajes.** Chats directos y grupos (hasta 20). Se comparten publicaciones, se ve entregado/leído y se pueden borrar los propios. Todavía no es en tiempo real: la app consulta cada pocos segundos (WebSocket llegará con Durable Objects).

**Rachas compartidas (opcionales, sin castigos).** Las dos personas tienen que aceptar. Un día cuenta cuando **ambas** se escriben ese día (hora UTC). Se pueden descansar hasta **2 días sin perderla**; pasado eso empieza una nueva, pero **se conservan la mejor racha y el total de días**. Se puede **pausar** (vacaciones) y **terminar** cuando quieras. No hay avisos de "vas a perderla". Las insignias de racha (7 Bronce, 30 Plata, 100 Oro, 200 Platino, 365 Diamante) las concede el servidor.

**Revisar denuncias de comentarios:**
```
npx wrangler d1 execute orya-db --remote --command "SELECT r.id, r.priority, r.reason, r.details, c.body FROM nv_comment_reports r JOIN nv_comments c ON c.id=r.comment_id WHERE r.status='open' ORDER BY r.priority DESC, r.created_at LIMIT 20"
```

> **Estado de la interfaz:** seguidores, cuentas privadas, comentarios, mensajes, grupos y rachas están activos. Las rachas no tienen límite de días; en pantalla se abrevian (1K, 1M, 1B).

## 14. Editar mensajes, llamadas y LIVE
- **Editar mensajes:** durante 15 minutos; queda la marca "editado". Eliminar: para todos, en cualquier momento.
- **Llamadas de voz y video 1 a 1:** el audio y el video van **directamente entre las dos personas** (WebRTC). El servidor solo ayuda a que se encuentren y guarda en el chat un registro con la duración. Solo se puede llamar a quien se puede escribir (respeta bloqueos y privacidad; los menores solo reciben llamadas de quienes siguen).
- **LIVE:** quien transmite envía su video directo a cada espectador (hasta **8** personas por ahora), con chat, reacciones, contador de espectadores y moderación (borrar mensajes, expulsar, desactivar el chat). Solo desde los **16 años**. Una cuenta privada solo transmite a quienes la siguen. Si quien transmite desaparece 60 segundos, la transmisión se cierra sola.
- **Más estabilidad en redes difíciles (recomendado):** por defecto se usan servidores STUN gratuitos, que funcionan en la mayoría de redes. Si alguna llamada no conecta (algunas redes de empresa o de datos móviles), añade un servidor TURN con estos secretos de Cloudflare: `npx wrangler secret put TURN_URLS`, `TURN_USERNAME` y `TURN_CREDENTIAL`. No hace falta tocar el código.
- **Para más de 8 espectadores** hará falta un servicio de video de Cloudflare (Realtime o Stream), que es de pago.
