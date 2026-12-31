[English](README.md) | Español

# postgres-rls-test-kit

**¿Puede leer tus filas quien no debe?** Pruebas en SQL para la seguridad a nivel de fila (RLS) de PostgreSQL. No necesita extensiones (sin pgTAP).

![Terminal, en inglés: se añade a propósito una política equivocada. Alice, del inquilino A, pide sus tareas y recibe Alice 1, Alice 2 y Bob 1; Bob es del inquilino B. Las pruebas lo notan: esperaban 2 filas y llegaron 3](docs/demo.gif)

Míralo en tu máquina (necesita PostgreSQL instalado y usa una base de datos desechable; con `PGHOST` puesto, [usa ese servidor](#ejecuta-todas-las-pruebas)):

```sh
git clone https://github.com/mateopinto56-go/postgres-rls-test-kit.git && cd postgres-rls-test-kit && bash tests/run.sh --demo
```

Eso corre sobre un ejemplo con datos inventados, no sobre tu base de datos. Para la tuya hay dos pasos: [mirar tus políticas](#mira-tus-propias-políticas), que es una sola orden, y [reescribir las comprobaciones](#prueba-tu-propio-esquema) para tus tablas.

## Mira tus propias políticas

```sh
psql -X -q -d DB -f sql/policies.sql
```

En Supabase no necesitas nada más: pega [el archivo](sql/policies.sql) en el [editor SQL](https://supabase.com/dashboard/project/_/sql/new) de tu proyecto y ejecútalo.

Lista las tablas sin RLS a las que llega alguien más; las vistas y las funciones `SECURITY DEFINER` que se saltan las políticas porque leen como su dueño, primero las funciones que ni miran quién pregunta; las políticas que se fían de `user_metadata`, que los usuarios de Supabase Auth [pueden cambiar](https://supabase.com/docs/guides/database/postgres/row-level-security#authjwt); las políticas de escritura que no miran quién pregunta; las que abren todas las filas a quien llega sin identificarse, como `tenant_id = current_tenant() or current_tenant() is null`; y las políticas cuya condición no mira ninguna columna de la fila, así que quien la cumple llega a todas las filas. En una base de datos con cuatro errores:

```text
    finding     | schema |   name   |  policy   | command | roles  |                  condition
----------------+--------+----------+-----------+---------+--------+---------------------------------------------
 no RLS         | public | coupons  |           | select  | anon   |
 skips RLS      | public | report   |           | select  | anon   | reads public.invoices as postgres
 whole role     | public | invoices | signed in | select  | public | using (auth.role() = 'authenticated'::text)
 all or nothing | public | profiles | edit      | update  | public | with check (auth.uid() IS NOT NULL)
```

Aquí cualquiera puede leer los cupones y, por la vista `report`, todas las facturas. Quien se haya registrado también puede leerlas todas en su tabla, y un usuario puede poner su perfil a nombre de otro.

Solo lee el catálogo: no cambia nada ni lee tus filas. Cada línea es algo que hay que leer, no siempre un error, y una lista vacía no significa que tus políticas estén bien. El principio de [`sql/policies.sql`](sql/policies.sql), en inglés, dice qué significa cada hallazgo y qué se queda fuera.

La hemos probado en 328 proyectos públicos. Cargamos en una base vacía lo que se pudo de las migraciones de cada uno, pusimos filas inventadas en sus tablas e intentamos verlas, cambiarlas, borrarlas y añadir otras como un visitante y como alguien recién registrado. Funcionaron 9.746 de esos intentos, y la lista nombra la tabla y la orden de 9.523, el 98 %. La mayor parte del resto son filas que una columna suya hace públicas, como `is_published = true`, y vistas que leen con los permisos de quien pregunta, sobre una tabla que sí está en la lista. Dijo `open anyway` 869 veces, en 7 de los proyectos. Probamos cada una de esas condiciones por separado, como un visitante, con una fila que no es de nadie: las 869 la dejaron pasar.

### Que no entre una nueva

Guarda la lista una vez y haz que cada pull request se compare con ella. En un proyecto con la [CLI de Supabase](https://supabase.com/docs/guides/local-development):

```sh
curl -fsSL -o supabase/policies.sql https://raw.githubusercontent.com/mateopinto56-go/postgres-rls-test-kit/v0.5.0/sql/policies.sql
supabase db start
supabase db reset # vacía tu base local y aplica todas las migraciones, como hará la comprobación
psql -X -q -At -v ON_ERROR_STOP=1 -f supabase/policies.sql postgresql://postgres:postgres@127.0.0.1:54322/postgres | sed '/^no RLS|realtime|messages_20/d' > supabase/policies.txt
```

Lee `policies.txt`: esas son las líneas que aceptas desde ahora. Guarda en el repositorio los dos archivos, y este como `.github/workflows/policies.yml`:

```yaml
name: policies
on: pull_request
permissions:
  contents: read
jobs:
  policies:
    runs-on: ubuntu-latest
    defaults: { run: { shell: bash } } # si psql falla, falla el trabajo
    steps:
      - uses: actions/checkout@v7
      - uses: supabase/setup-cli@v3
        with: { version: 3.8.0 } # la tuya: supabase --version
      - run: supabase db start
      - run: psql -X -q -At -v ON_ERROR_STOP=1 -f supabase/policies.sql postgresql://postgres:postgres@127.0.0.1:54322/postgres | sed '/^no RLS|realtime|messages_20/d' | diff supabase/policies.txt -
```

El `sed` quita las tablas que añade Supabase por su cuenta, una por cada día de los mensajes de Realtime. Una migración que abra una tabla hace fallar la comprobación, y la línea que empieza por `>` dice qué abre. Si es a propósito, ejecuta `supabase db reset`, guarda la lista otra vez y súbela: quien revise el cambio verá la línea nueva. Cuando cierres algo, una línea con `<` pide lo mismo. Sin Supabase, carga tus migraciones en un PostgreSQL de [service container](https://docs.github.com/actions/tutorials/use-containerized-services/create-postgresql-service-containers) en vez del segundo y el tercer paso.

## Qué trae

- `sql/schema.sql`: el ejemplo, con cuatro tablas (tenants, users, projects, tasks). Cada miembro ve sus proyectos y tareas, además de su inquilino y todos sus usuarios; el administrador ve todas las filas de su inquilino y `app_anon` no ve nada. La identidad sale de la configuración `request.jwt.claims` (la convención de PostgREST y Supabase).
- `sql/tests.sql`: 84 comprobaciones en una transacción que termina en `ROLLBACK`. 81 cambian a un rol limitado, porque los superusuarios se saltan RLS; las otras tres leen el catálogo. Leer, crear, cambiar y borrar se prueban en las cuatro tablas con cada tipo de usuario, mirando qué filas se alcanzan. También falla si una tabla de `public` no tiene RLS forzado o no tiene política, si una tabla, vista o columna está concedida a `PUBLIC` y si un rol de la API puede hacer `TRUNCATE`.
- `sql/policies.sql`: la consulta que lista las políticas abiertas, las tablas sin RLS y las vistas y funciones que se la saltan.
- `tests/run.sh`: ejecuta las comprobaciones sobre el ejemplo, que debe pasar, y después lo rompe de 255 maneras, como dejar entrar a quien no debe. Las comprobaciones deben rechazarlas todas.

## Ejecuta todas las pruebas

```sh
bash tests/run.sh
```

![Una terminal: bash tests/run.sh dice ALL RLS TESTS PASSED, luego añade fallos a propósito, cuenta los rechazados y termina con ALL CHECKS PASSED.](docs/demo.svg)

CI ejecuta las pruebas con PostgreSQL 16, y una vez con la versión que trae la imagen de Ubuntu de GitHub (`.github/workflows/ci.yml`).

- Necesita PostgreSQL (`psql`, `initdb` y `pg_ctl`, en el PATH o donde los instalan Debian, Ubuntu y Homebrew), además de `python3` (`tests/run.sh` lo usa para generar las variantes rotas): sin `PGHOST` levanta un clúster local desechable en una carpeta temporal y lo elimina.
- Para usar un servidor existente, define las variables `PG*` estándar (ver `examples/pg-connection.example.conf`; CI usa un contenedor de servicio). En ese servidor el script borra las bases de datos que crea, pero los roles `app_user` y `app_anon` se quedan: `sql/schema.sql` los crea si no existen, y los roles son de todo el servidor. Antes de borrarlos, comprueba que nada tuyo los usa.
- Si paras el script a medias (con Ctrl-C o cerrando la terminal), puede dejar su carpeta temporal y PostgreSQL en marcha o, en tu servidor, bases de datos y roles con nombre `rls_kit_…`.

## Prueba tu propio esquema

- Carga tu esquema en una base de datos (usa una copia, no una base en uso: las pruebas cambian y borran filas y, aunque todo se deshace, bloquean las tablas y disparan sus triggers), reescribe en `sql/tests.sql` los datos, las filas que puede alcanzar cada identidad (`t.allowed`) y las 81 comprobaciones que nombran tablas del ejemplo, más el `delete from tasks;` que hay entre ellas (si tus id no son `uuid`, cambia ese tipo en `t.allowed`, `uuid[]` y `::uuid` en `t.as_everyone`, y `uid` y `tid` en las cinco funciones anteriores y en `t.who`), y ejecuta `psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql`.
- Conéctate como superusuario, o con un rol con `BYPASSRLS` que pueda escribir en las tablas de tu esquema, crear un esquema en la base y hacer `SET ROLE` a los dos roles de la API; con menos, la ejecución se para con un error.

Prueba `UPDATE` y `DELETE` sin `WHERE`, como hace `as_everyone` (deshace cada sentencia). Con un `WHERE`, PostgreSQL aplica también la política de `SELECT`, y una política que abre solo `DELETE` a todas las filas parece segura.

## El problema que resuelve

[CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) describe webs generadas con Lovable cuyas tablas se podían leer o escribir sin iniciar sesión, porque su seguridad por filas no bastaba. El proveedor lo discute: dice que cada cliente debe proteger los datos de su aplicación. Una prueba puede detectarlo si cubre esa tabla y esa operación. `tests/run.sh` rompe el ejemplo de esa forma a propósito (una tabla sin RLS, una política que deja leer a peticiones anónimas) y comprueba que las pruebas fallan cada vez.

## Uso con Supabase

En un proyecto local (`supabase start`) o en otro que no esté en producción:

```sh
bash scripts/supabase.sh | psql -X -q -o /dev/null postgresql://postgres:postgres@127.0.0.1:54322/postgres
```

Ejecuta el ejemplo y sus 84 comprobaciones con los roles y el `auth.uid()` de Supabase, y termina con `ALL RLS TESTS PASSED`. Es una sola transacción que se deshace, así que no queda nada en el proyecto. Usa uno sin tablas tuyas: si hay una llamada `tenants`, `users`, `projects` o `tasks`, o un esquema `app` o `t`, se para, y las comprobaciones miran todas las tablas de `public`.

Para tu propio esquema, guarda el archivo (`bash scripts/supabase.sh > supabase-tests.sql`), pon tus tablas y políticas donde el ejemplo tiene las suyas y sigue [Prueba tu propio esquema](#prueba-tu-propio-esquema). `t.set_claims` escribe el token: si el tuyo lleva el inquilino en otro sitio, como `app_metadata`, cámbialo ahí.

**Las tablas nuevas traen `TRUNCATE`.** Supabase está [cambiando](https://supabase.com/changelog/45329) lo que `anon` y `authenticated` pueden hacer con una tabla nueva de `public`: antes, leerla y escribirla; después, nada de eso hasta que lo concedas. En los dos casos [conservan `truncate`](https://supabase.com/docs/guides/api/securing-your-api#default-privileges), y RLS no se aplica ahí. La Data API no lo usa; una función de la base que se ejecute como uno de ellos sí puede. La última comprobación falla si lo encuentra, y el ejemplo lo retira con `revoke all`.

## Límites

- Las comprobaciones prueban las políticas y permisos que escribes; no pueden encontrar una política en la que no pensaste, y `sql/policies.sql` solo encuentra las clases que lista al principio.
- La comprobación de RLS cubre las tablas normales y las particionadas de `public`; las vistas y las tablas foráneas no se comprueban.
- Las claims se aceptan tal cual (una API real verifica antes el token).
- Las vistas, las funciones `SECURITY DEFINER` y los buckets de almacenamiento necesitan sus propias pruebas; añádelas con los mismos ayudantes.
- Las funciones que `PUBLIC` puede ejecutar no se avisan: PostgreSQL concede ese permiso en cada función nueva, y un esquema normal fallaría siempre. Las peligrosas son las `SECURITY DEFINER`, que se saltan RLS cuando su dueño se la salta; `sql/policies.sql` las lista y dice cuáles no miran quién pregunta.

Las comprobaciones trabajan con los datos de ejemplo. No detectan: una clave foránea con `ON DELETE CASCADE`, que borra filas que RLS protegería; un rol de la API que es miembro de un rol con `BYPASSRLS`; ni una política que depende de un valor que el ejemplo no tiene, como `using (done)` u otro `app_role`. Tampoco prueban una petición de `app_user` cuyas claims no nombran usuario. Tampoco avisan de una vista o vista materializada concedida a un rol de la API en vez de a `PUBLIC`; `sql/policies.sql` la lista si se salta RLS.

## Licencia

MIT, ver [LICENSE](LICENSE).

---

¿Lo quieres montado en tu equipo o negocio? → [Lo instalamos por ti](https://github.com/mateopinto56-go/agent-ops-toolkit/blob/main/docs/lo-instalamos.md?utm_source=github&utm_medium=readme&utm_campaign=postgres-rls-test-kit)
