[English](README.md) | Español

# postgres-rls-test-kit

Un kit de SQL puro para **probar con honestidad la seguridad a nivel de fila (RLS) de PostgreSQL**: un pequeño esquema de ejemplo multi-inquilino (tenants, users, projects, tasks; todos los datos son inventados) y un archivo de pruebas que lo ejercita con roles reales sin privilegios. No necesita extensiones (sin pgTAP).

- `sql/schema.sql`: aislamiento por inquilino y por propietario, administrador del inquilino, `FORCE ROW LEVEL SECURITY`, una clave foránea compuesta para que una tarea no pueda apuntar al proyecto de otro inquilino, y un rol `app_anon` sin privilegios. La identidad sale de la configuración `request.jwt.claims` (la convención de PostgREST y Supabase).
- `sql/tests.sql`: 37 comprobaciones en una transacción que termina en `ROLLBACK`. Los ayudantes cambian a un rol real con `SET LOCAL ROLE` (los superusuarios se saltan RLS, así que probar como superusuario no demuestra nada): `as_count` (filas visibles), `as_changes` (filas afectadas por una escritura), `as_error` (una sentencia debe fallar con un SQLSTATE dado), `as_no_access`. También comprueba que toda tabla pública tenga RLS activado **y forzado** y al menos una política, y que ninguna tabla ni columna de `public` esté concedida a `PUBLIC`.
- `tests/run.sh`: ejecuta las pruebas sobre el ejemplo (deben pasar) y sobre **once variantes rotas a propósito** (una política abierta a todos, falta la comprobación del propietario, un `WITH CHECK` débil en tasks y en projects, RLS sin forzar, lectura anónima en tasks y en projects, escrituras permitidas en una tabla de solo lectura, una tabla sin RLS, una tabla particionada sin RLS, una columna legible por `PUBLIC`) que las pruebas deben rechazar. Si un mutante sobrevive, las pruebas tienen un hueco.

Hueco conocido: una política añadida que abre solo `DELETE` a todas las filas pasa hoy estas pruebas, y también una que abre solo `UPDATE`, con un `WITH CHECK` estricto o con `true`. Las comprobaciones de esas escrituras usan un `WHERE`, y entonces PostgreSQL aplica también la política de `SELECT`, que tapa el problema.

## Instalación y ejecución

```sh
git clone https://github.com/mateopinto56-go/postgres-rls-test-kit.git && cd postgres-rls-test-kit
bash tests/run.sh
```

CI ejecuta las pruebas con PostgreSQL 16 (`.github/workflows/ci.yml`); CI no prueba otras versiones.

Necesita `psql`, `initdb` y `pg_ctl` en el PATH, además de `python3` (`tests/run.sh` lo usa para generar las variantes rotas): sin `PGHOST` levanta un clúster local desechable en una carpeta temporal y lo elimina. Para usar un servidor existente, define las variables `PG*` estándar (ver `examples/pg-connection.example.conf`; CI usa un contenedor de servicio). En ese servidor el script borra las bases de datos que crea, pero los roles `app_user` y `app_anon` se quedan: `sql/schema.sql` los crea si no existen, y los roles son de todo el servidor. Antes de borrarlos, comprueba que nada tuyo los usa.

Para ejecutar solo las pruebas contra tu propio esquema: cárgalo en una base de datos, adapta la sección de preparación de `sql/tests.sql` y ejecuta `psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql`.

## Uso con Supabase

Sustituye el cuerpo de `app.uid()` por `auth.uid()` (y toma las claims de inquilino y rol de `auth.jwt()`), usa el rol `authenticated` en lugar de `app_user` y `SET LOCAL ROLE authenticated` en los ayudantes. Casi todas las aserciones de `sql/tests.sql` llevan además el rol como argumento: cambia ahí `'app_user'` por `'authenticated'` y `'app_anon'` por `'anon'`. Los proyectos de Supabase pueden conceder todos los permisos de las tablas nuevas de `public` a `anon` y `authenticated` ([permisos por defecto](https://supabase.com/docs/guides/api/securing-your-api#default-privileges)), y entonces falla la comprobación de que `users` no se puede modificar. En `sql/schema.sql`, después de los `create table` y antes de los `grant`, añade `revoke all on table tenants, users, projects, tasks from anon, authenticated;`. No hemos ejecutado estos pasos en un proyecto de Supabase.

## Límites

Prueba las políticas y permisos que escribes; no puede encontrar una política en la que no pensaste. La comprobación de RLS cubre las tablas normales y las particionadas de `public`; las vistas y las tablas foráneas no se comprueban. Las claims se aceptan tal cual (una API real verifica antes el token). Las vistas, las funciones `SECURITY DEFINER` y los buckets de almacenamiento necesitan sus propias pruebas; añádelas con los mismos ayudantes.

## Licencia

MIT, ver [LICENSE](LICENSE).

---

¿Lo quieres montado en tu equipo o negocio? → [Lo instalamos por ti](https://github.com/mateopinto56-go/agent-ops-toolkit/blob/main/docs/lo-instalamos.md?utm_source=github&utm_medium=readme&utm_campaign=postgres-rls-test-kit)
