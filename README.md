# Sinalizador de Conexão — Banco Exposto (C++)

Verifica se algum banco de dados está **exposto na rede**: lê
`/proc/net/tcp` e `/proc/net/tcp6` (Linux) e sinaliza porta de
banco escutando fora do localhost — a porta aberta que o invasor
procura primeiro.

## Compilar e rodar

```bash
g++ -O2 -std=c++17 db_exposure_check.cpp -o db_exposure_check
./db_exposure_check
```

Código de saída: `0` = nada exposto, `2` = exposição encontrada,
`1` = erro — dá pra usar em automação e alertas.

## O que ele sinaliza

- **[CRÍTICO]** banco escutando em todas as interfaces
  (`0.0.0.0` ou `::` no IPv6), com recomendação de bind local
- **[AVISO]** banco escutando num IP de rede (ex.: `192.168.1.1`)
- Banco só em `127.0.0.1`/`::1` é o correto e não gera alerta

Portas vigiadas: MySQL/MariaDB (3306), PostgreSQL (5432),
MongoDB (27017), Redis (6379), SQL Server (1433), Oracle (1521),
Elasticsearch (9200), Memcached (11211), CouchDB (5984),
Cassandra (9042), Neo4j (7474), InfluxDB (8086) e etcd (2379) —
cada alerta diz o nome do banco, não só o número da porta.
