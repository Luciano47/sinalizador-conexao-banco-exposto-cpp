// db_exposure_check.cpp — Sinalizador de conexão (verificando banco exposto)
// Compilar: g++ -O2 -std=c++17 db_exposure_check.cpp -o db_exposure_check
//
// Lê /proc/net/tcp e /proc/net/tcp6 e sinaliza banco de dados
// escutando fora do localhost — a porta aberta que o invasor procura.
// Código de saída: 0 = nada exposto, 2 = exposição encontrada,
// 1 = erro (sem /proc, ou seja, não é Linux).
//
// Uso: ./db_exposure_check [pasta_proc_net]   (padrão: /proc/net)

#include <arpa/inet.h>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>

// Portas conhecidas de bancos e serviços de dados
static const std::map<int, std::string> DB_PORTS = {
    {3306, "MySQL/MariaDB"}, {5432, "PostgreSQL"}, {27017, "MongoDB"},
    {6379, "Redis"},         {1433, "SQL Server"}, {1521, "Oracle"},
    {9200, "Elasticsearch"}, {11211, "Memcached"}, {5984, "CouchDB"},
    {9042, "Cassandra"},     {7474, "Neo4j"},      {8086, "InfluxDB"},
    {2379, "etcd"},
};

static bool parseHex(const std::string& s, unsigned long& valor) {
    try {
        size_t usados = 0;
        valor = std::stoul(s, &usados, 16);
        return usados == s.size();
    } catch (...) {
        return false;
    }
}

// /proc/net/tcp: IPv4 em hex little-endian (0100007F = 127.0.0.1)
static std::string decodificarIPv4(const std::string& hex) {
    unsigned long ip = 0;
    if (!parseHex(hex, ip)) return "";
    in_addr in{};
    in.s_addr = static_cast<in_addr_t>(ip);
    char buf[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET, &in, buf, sizeof(buf)) ? buf : "";
}

// /proc/net/tcp6: IPv6 em 4 blocos de 32 bits, cada um little-endian
static std::string decodificarIPv6(const std::string& hex) {
    if (hex.size() != 32) return "";
    in6_addr in{};
    for (int bloco = 0; bloco < 4; ++bloco) {
        unsigned long valor = 0;
        if (!parseHex(hex.substr(bloco * 8, 8), valor)) return "";
        for (int byte = 0; byte < 4; ++byte)
            in.s6_addr[bloco * 4 + byte] =
                static_cast<unsigned char>((valor >> (byte * 8)) & 0xFF);
    }
    char buf[INET6_ADDRSTRLEN];
    return inet_ntop(AF_INET6, &in, buf, sizeof(buf)) ? buf : "";
}

static bool ehLocalhost(const std::string& ip) {
    return ip.rfind("127.", 0) == 0 || ip == "::1";
}

static bool escutaEmTudo(const std::string& ip) {
    return ip == "0.0.0.0" || ip == "::";
}

int main(int argc, char* argv[]) {
    std::string pastaProc = argc > 1 ? argv[1] : "/proc/net";

    std::cout << "=== Verificação de exposição de bancos ===\n";
    int problems = 0;
    bool leuAlgum = false;
    std::set<std::pair<std::string, int>> jaSinalizado;  // sem alerta repetido

    for (const char* arquivo : {"tcp", "tcp6"}) {
        std::ifstream f(pastaProc + "/" + arquivo);
        if (!f) continue;
        leuAlgum = true;

        std::string line;
        std::getline(f, line);  // cabeçalho
        while (std::getline(f, line)) {
            std::istringstream iss(line);
            std::string sl, localAddr, remAddr, state;
            if (!(iss >> sl >> localAddr >> remAddr >> state)) continue;
            if (state != "0A") continue;  // 0A = LISTEN

            auto colon = localAddr.rfind(':');
            if (colon == std::string::npos) continue;
            unsigned long portaHex = 0;
            if (!parseHex(localAddr.substr(colon + 1), portaHex)) continue;
            int port = static_cast<int>(portaHex);

            auto banco = DB_PORTS.find(port);
            if (banco == DB_PORTS.end()) continue;

            std::string ipHex = localAddr.substr(0, colon);
            std::string ip = std::string(arquivo) == "tcp6"
                                 ? decodificarIPv6(ipHex)
                                 : decodificarIPv4(ipHex);
            if (ip.empty() || ehLocalhost(ip)) continue;
            if (!jaSinalizado.insert({ip, port}).second) continue;

            if (escutaEmTudo(ip)) {
                std::cout << "[CRÍTICO] " << banco->second << " (porta "
                          << port << ") escutando em TODAS as interfaces ("
                          << ip << ")\n";
                std::cout << "          Recomendação: altere o bind para "
                             "127.0.0.1 e feche a porta no firewall\n";
            } else {
                std::cout << "[AVISO] " << banco->second << " (porta " << port
                          << ") escutando em " << ip << "\n";
            }
            ++problems;
        }
    }

    if (!leuAlgum) {
        std::cerr << "Não foi possível ler " << pastaProc
                  << "/tcp (precisa de Linux)\n";
        return 1;
    }
    if (problems == 0)
        std::cout << "OK: nenhum banco exposto em interfaces públicas.\n";
    return problems > 0 ? 2 : 0;
}
