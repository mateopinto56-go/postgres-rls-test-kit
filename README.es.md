[English](README.md) | Español

# postgres-rls-test-kit

Un kit de SQL puro para **probar con honestidad la seguridad a nivel de fila (RLS) de PostgreSQL**: un pequeño esquema de ejemplo multi-inquilino (tenants, users, projects, tasks; todos los datos son inventados) y un archivo de pruebas que lo ejercita con roles reales sin privilegios. No necesita extensiones (sin pgTAP).

![Una terminal: bash tests/run.sh dice ALL RLS TESTS PASSED, luego rompe a propósito cada política, cuenta cuántas variantes rotas se rechazaron y termina con ALL CHECKS PASSED.](docs/demo.svg)

- `sql/schema.sql`: aislamiento por inquilino y por propietario, administrador del inquilino, `FORCE ROW LEVEL SECURITY`, una clave foránea compuesta para que una tarea no pueda apuntar al proyecto de otro inquilino, y un rol `app_anon` sin privilegios. La identidad sale de la configuración `request.jwt.claims` (la convención de PostgREST y Supabase).
- `sql/tests.sql`: 86 comprobaciones en una transacción que termina en `ROLLBACK`. Los ayudantes cambian a un rol real con `SET LOCAL ROLE` (los superusuarios se saltan RLS, así que probar como superusuario no demuestra nada): `as_count` (filas visibles), `as_changes` (filas afectadas por una escritura), `as_error` (una sentencia debe fallar con un SQLSTATE dado), `as_no_access`, `as_everyone` (una sentencia con cada identidad). Leer, crear, cambiar y borrar se prueban en cada una de las cuatro tablas como miembro, como administrador del inquilino, como miembro con una claim de otro inquilino, sin claims y con el rol anónimo, con claims y sin ellas, y los cambios también columna a columna; cuenta qué filas se alcanzan, no solo cuántas. También comprueba que toda tabla pública tenga RLS activado **y forzado** y al menos una política, y que ninguna tabla, vista, vista materializada ni columna de `public` esté concedida a `PUBLIC`, y que ningún rol de la API pueda hacer `TRUNCATE` de una tabla.
- `tests/run.sh`: ejecuta las pruebas sobre el ejemplo (deben pasar) y sobre **trece variantes rotas a propósito** (una política abierta a todos, falta la comprobación del propietario, un `WITH CHECK` débil en tasks y en projects, RLS sin forzar, lectura anónima en tasks y en projects, escrituras permitidas en una tabla de solo lectura, una tabla sin RLS, una tabla particionada sin RLS, una columna, una vista materializada y una columna de ella legibles por `PUBLIC`) que las pruebas deben rechazar. Después añade, de una en una, políticas que abren una sola operación en una sola tabla a quien no debe tenerla: **111 variantes** sobre las 16 parejas de operación y tabla, y las pruebas también deben rechazarlas. **Otras 79** abren una sola columna, abren una tabla a peticiones sin claims, conceden `TRUNCATE` o hacen a un rol de la API dueño de una tabla, y **otras 35** cambian una fila por otra ajena o quitan un acceso que debe estar. Si un mutante sobrevive, las pruebas tienen un hueco.

Cuando añadas tus tablas, prueba `UPDATE` y `DELETE` sin `WHERE`, como hace `as_everyone` (deshace cada sentencia). Con un `WHERE`, PostgreSQL aplica también la política de `SELECT`, y una política que abre solo `DELETE` a todas las filas parece segura.

## Instalación y ejecución

```sh
git clone https://github.com/mateopinto56-go/postgres-rls-test-kit.git && cd postgres-rls-test-kit && bash tests/run.sh
```

CI ejecuta las pruebas con PostgreSQL 16, y una vez con la versión que trae la imagen de Ubuntu de GitHub (`.github/workflows/ci.yml`).

Necesita PostgreSQL (`psql`, `initdb` y `pg_ctl`, en el PATH o donde los instalan Debian, Ubuntu y Homebrew), además de `python3` (`tests/run.sh` lo usa para generar las variantes rotas): sin `PGHOST` levanta un clúster local desechable en una carpeta temporal y lo elimina. Para usar un servidor existente, define las variables `PG*` estándar (ver `examples/pg-connection.example.conf`; CI usa un contenedor de servicio). En ese servidor el script borra las bases de datos que crea, pero los roles `app_user` y `app_anon` se quedan: `sql/schema.sql` los crea si no existen, y los roles son de todo el servidor. Antes de borrarlos, comprueba que nada tuyo los usa.

Para ejecutar solo las pruebas contra tu propio esquema: cárgalo en una base de datos (usa una copia, no una base en uso: las pruebas cambian y borran filas y, aunque todo se deshace, bloquean las tablas y disparan sus triggers), adapta la sección de preparación de `sql/tests.sql` y las filas que puede alcanzar cada identidad (`t.allowed`), y ejecuta `psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql`. Conéctate como superusuario, o con un rol con `BYPASSRLS` que pueda escribir en esas tablas, crear un esquema en la base y hacer `SET ROLE` a los dos roles de la API; con menos, la ejecución se para con un error.

## El problema que resuelve

[CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) describe webs generadas con Lovable cuyas tablas se podían leer o escribir sin iniciar sesión, porque su seguridad por filas no bastaba. El proveedor lo discute: dice que cada cliente responde de proteger los datos de su aplicación. Sea de quien sea la responsabilidad, es un error que una prueba puede encontrar. `tests/run.sh` rompe el ejemplo de esa forma a propósito (una tabla sin RLS, una política que deja leer a peticiones anónimas) y comprueba que las pruebas fallan cada vez.

## Uso con Supabase

Sustituye el cuerpo de `app.uid()` por `auth.uid()` (y toma las claims de inquilino y rol de `auth.jwt()`), usa el rol `authenticated` en lugar de `app_user` y `SET LOCAL ROLE authenticated` en los ayudantes. Casi todas las aserciones de `sql/tests.sql` llevan además el rol como argumento: cambia ahí `'app_user'` por `'authenticated'` y `'app_anon'` por `'anon'`. Los proyectos de Supabase pueden conceder todos los permisos de las tablas nuevas de `public` a `anon` y `authenticated` ([permisos por defecto](https://supabase.com/docs/guides/api/securing-your-api#default-privileges)), y entonces falla la comprobación de que `users` no se puede modificar. En `sql/schema.sql`, después de los `create table` y antes de los `grant`, añade `revoke all on table tenants, users, projects, tasks from anon, authenticated;`. No hemos ejecutado estos pasos en un proyecto de Supabase.

## Límites

Prueba las políticas y permisos que escribes; no puede encontrar una política en la que no pensaste. La comprobación de RLS cubre las tablas normales y las particionadas de `public`; las vistas y las tablas foráneas no se comprueban. Las claims se aceptan tal cual (una API real verifica antes el token). Las vistas, las funciones `SECURITY DEFINER` y los buckets de almacenamiento necesitan sus propias pruebas; añádelas con los mismos ayudantes. Las funciones que `PUBLIC` puede ejecutar no se avisan: PostgreSQL concede ese permiso en cada función nueva, y un esquema normal fallaría siempre. Las peligrosas son las `SECURITY DEFINER`, que se saltan RLS cuando su dueño se la salta; `select oid::regprocedure from pg_proc where prosecdef and pronamespace = 'public'::regnamespace;` lista las de `public`.

Las comprobaciones trabajan con los datos de ejemplo. No detectan: una clave foránea con `ON DELETE CASCADE`, que borra filas que RLS protegería; un rol de la API que es miembro de un rol con `BYPASSRLS`; ni una política que depende de un valor que el ejemplo no tiene, como `using (done)` u otro `app_role`. Tampoco prueban una petición cuyas claims traen un rol y ningún usuario, como las que PostgREST envía para un anónimo. Tampoco avisan de una vista o vista materializada concedida a un rol de la API en vez de a `PUBLIC`.

## Licencia

MIT, ver [LICENSE](LICENSE).

---

¿Lo quieres montado en tu equipo o negocio? → [Lo instalamos por ti](https://github.com/mateopinto56-go/agent-ops-toolkit/blob/main/docs/lo-instalamos.md?utm_source=github&utm_medium=readme&utm_campaign=postgres-rls-test-kit)
