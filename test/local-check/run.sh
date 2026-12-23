#!/usr/bin/env bash
# 이 브랜치로 만든 플러그인을 로컬 Docker OpenSearch 2대 + Prometheus 에 올려 확인한다. 127.0.0.1 에만 연다.
#   run.sh        빌드하고 띄운 뒤 확인한다(끝나도 컨테이너는 남는다)
#   run.sh check  떠 있는 컨테이너로 확인만 다시 한다
#   run.sh down   이 스크립트가 만든 컨테이너와 네트워크를 지운다
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION=$(sed -n 's/^opensearch_version *= *//p' gradle.properties)
PLUGIN=$(sed -n 's/^version *= *//p' gradle.properties)
ZIP="$PWD/build/distributions/prometheus-exporter-$PLUGIN.zip"
PW=${OS_LOCAL_PASSWORD:-'Loc4l-Only-Test!9'}   # 로컬 컨테이너 전용
NET=os-exporter-check
N1=$NET-1; N2=$NET-2; PROM=$NET-prom
P1=19201; P2=19202; PP=19090
GOODS=goods_20261222_000000
KNN=knn_local_check
FAIL=0

ok()   { echo "  OK    $*"; }
bad()  { echo "  FAIL  $*"; FAIL=1; }
is()   { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: $2 (기대값 $3)"; fi; }
os()   { local port=$1 path=$2; shift 2; curl -sS -m 60 -u "admin:$PW" -H 'content-type: application/json' "localhost:$port$path" "$@"; }
code() { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@" || true; }
prom() { curl -sS -m 10 "localhost:$PP/api/v1/query" --data-urlencode "query=$1"; }
wait_for() { # wait_for <설명> <명령...>
  local what=$1 i; shift
  for i in $(seq 90); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done
  echo "시간 초과: $what (docker logs $N1)"; exit 1
}

down() { docker rm -f $N1 $N2 $PROM >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }

node() { # node <이름> <포트>
  docker run -d --name "$1" --hostname "$1" --network $NET -p "127.0.0.1:$2:9200" -m 2g \
    -v "$ZIP:/tmp/plugin.zip:ro" \
    -e cluster.name=local-check -e node.name="$1" \
    -e discovery.seed_hosts=$N1,$N2 -e cluster.initial_cluster_manager_nodes=$N1,$N2 \
    -e plugins.security.ssl.http.enabled=false \
    -e OPENSEARCH_INITIAL_ADMIN_PASSWORD="$PW" \
    -e OPENSEARCH_JAVA_OPTS='-Xms768m -Xmx768m' \
    --entrypoint bash "opensearchproject/opensearch:$VERSION" \
    -c './bin/opensearch-plugin install --batch file:///tmp/plugin.zip && exec ./opensearch-docker-entrypoint.sh opensearch' >/dev/null
}

ready() { os $P1 /_cluster/health | jq -e '.number_of_nodes == 2 and .status == "green"' && [ "$(code -u "admin:$PW" localhost:$P2)" = 200 ]; }

up() {
  ./gradlew bundlePlugin -q --console=plain 2>/dev/null
  down
  docker network create $NET >/dev/null
  node $N1 $P1; node $N2 $P2
  echo "노드 2대가 뜨기를 기다린다"
  wait_for "클러스터 green" ready
  # namespace 라벨은 운영에서 ServiceMonitor 수집 때 붙는 라벨을 흉내 낸 것이다.
  docker run -d --name $PROM --network $NET -p "127.0.0.1:$PP:9090" -e PW="$PW" --entrypoint sh prom/prometheus:v3.5.0 -c '
    printf %s "$PW" > /tmp/pw
    cat > /tmp/p.yml <<Y
global: {scrape_interval: 5s, scrape_timeout: 5s}
scrape_configs:
  - job_name: opensearch
    metrics_path: /_prometheus/metrics
    basic_auth: {username: admin, password_file: /tmp/pw}
    static_configs:
      - targets: ["'$N1':9200", "'$N2':9200"]
        labels: {namespace: local}
Y
    exec prometheus --config.file=/tmp/p.yml --storage.tsdb.path=/tmp/data' >/dev/null
}

docs() { # docs <인덱스> <건수>
  local i; for i in $(seq "$2"); do printf '{"index":{}}\n{"v":[%s,1]}\n' "$i"; done |
    os $P1 "/$1/_bulk?refresh=true" --data-binary @- | jq -e '.errors == false' >/dev/null
}
doc_number() { os "$1" /_prometheus/metrics | sed -n "s/^opensearch_index_doc_number{.*index=\"$2\",context=\"primaries\",} //p"; }
goods_seen() { prom "opensearch_index_doc_number{index=\"$GOODS\",context=\"primaries\"} == $1" | jq -e '.data.result | length == 2'; }

check() {
  echo "1) 플러그인 설치와 기동 (security 켬, HTTP TLS 끔)"
  is "설치된 노드 수" "$(os $P1 '/_cat/plugins?format=json' | jq "[.[] | select(.component==\"prometheus-exporter\" and .version==\"$PLUGIN\")] | length")" 2
  is "security 플러그인 노드 수" "$(os $P1 '/_cat/plugins?format=json' | jq '[.[] | select(.component=="opensearch-security")] | length')" 2

  echo "2) 인증"
  local p
  for p in $P1 $P2; do
    is "$p 인증 있음" "$(code -u "admin:$PW" localhost:$p/_prometheus/metrics)" 200
    is "$p 인증 없음" "$(code localhost:$p/_prometheus/metrics)" 401
  done

  echo "3) $GOODS 문서 수와 알림 PromQL"
  os $P1 "/$GOODS,$KNN?ignore_unavailable=true" -XDELETE >/dev/null
  os $P1 "/$GOODS" -XPUT -d '{"settings":{"number_of_shards":2,"number_of_replicas":1}}' >/dev/null
  docs $GOODS 3; is "3건 넣은 뒤 primaries" "$(doc_number $P1 $GOODS)" 3.0
  wait_for "Prometheus 가 3건을 수집" goods_seen 3
  docs $GOODS 5; is "5건 더 넣은 뒤 primaries" "$(doc_number $P1 $GOODS)" 8.0
  wait_for "Prometheus 가 8건을 수집" goods_seen 8
  local r
  r=$(prom 'max by(data_set) (label_replace(increase(opensearch_index_doc_number{namespace="local", context="primaries", index=~"^goods.*"}[1m]), "data_set", "$1", "index", "([a-z_]+[a-z])((_)?[_a-z0-9]+)?"))')
  is "알림 식의 data_set" "$(jq -r '[.data.result[].metric.data_set] | join(",")' <<<"$r")" goods
  is "알림 식의 증가량이 1 이상(알림 안 울림)" "$(jq -r '.data.result[0].value[1] // "0" | tonumber >= 1' <<<"$r")" true
  echo "        증가량 $(jq -r '.data.result[0].value[1] // "없음"' <<<"$r")"

  echo "4) kNN 지표"
  os $P1 /$KNN -XPUT -d '{"settings":{"index.knn":true,"number_of_shards":2,"number_of_replicas":1},"mappings":{"properties":{"v":{"type":"knn_vector","dimension":2,"method":{"name":"hnsw","engine":"faiss"}}}}}' >/dev/null
  docs $KNN 20
  for p in 1 2 3 4 5 6; do os $P1 /$KNN/_search -d '{"query":{"knn":{"v":{"vector":[1,2],"k":2}}}}' | jq -e '.hits.hits | length > 0' >/dev/null; done
  # kNN 값은 플러그인이 30초 캐시한다. 캐시가 갱신될 때까지 기다린다.
  wait_for "kNN 지표 갱신" knn_seen
  for p in $P1 $P2; do
    is "$p kNN 지표 종류" "$(os $p /_prometheus/metrics | grep -o '^opensearch_knn_[a-z_]*' | sort -u | wc -l | tr -d ' ')" 61
    os $p /_prometheus/metrics | grep -E "^opensearch_knn_(query_requests|index_cache_graph_count)" | sed 's/^/        /'
  done

  echo "5) 노드별 수집과 응답 시간"
  for p in $P1 $P2; do
    is "$p 이 내보내는 노드" "$(os $p /_prometheus/metrics | sed -n 's/^opensearch_jvm_mem_heap_used_bytes{.*node="\([^"]*\)".*/\1/p' | sort -u | paste -sd, -)" "$NET-$((p - 19200))"
    is "$p kNN 지표의 노드 id 가 자기 것" "$(os $p /_prometheus/metrics | sed -n 's/^opensearch_knn_query_requests{.*nodeid="\([^"]*\)".*/\1/p' | sort -u | paste -sd, -)" "$(os $p /_nodes/_local | jq -r '.nodes | keys[0]')"
  done
  is "Prometheus 가 수집 중인 노드 수" "$(prom 'sum(up{job="opensearch"})' | jq -r '.data.result[0].value[1]')" 2
  # 인덱스가 많을 때도 본다.
  for p in $(seq 40); do os $P1 /filler_$p -XPUT -d '{"settings":{"number_of_shards":2,"number_of_replicas":1}}' -o /dev/null & done; wait
  local t
  for p in $P1 $P2; do
    t=$(for i in $(seq 20); do curl -s -o /dev/null -w '%{time_total} %{size_download}\n' -u "admin:$PW" localhost:$p/_prometheus/metrics; done | sort -n | awk '{a[NR]=$1; b=$2} END {printf "%.0f %.0f %.0f", a[10]*1000, a[NR]*1000, b/1024}')
    set -- $t
    echo "        $p 20회: 중앙값 $1ms, 최대 $2ms, 크기 $3KB (인덱스 $(os $P1 '/_cat/indices?format=json' | jq length)개)"
    is "$p 최대 1초 미만" "$([ "$2" -lt 1000 ] && echo true || echo false)" true
  done
  os $P1 '/filler_*' -XDELETE >/dev/null || true

  echo "6) 로그의 플러그인 오류"
  for p in $N1 $N2; do
    local e
    e=$(docker logs $p 2>&1 | grep -E 'WARN|ERROR|FATAL|Exception' | grep -iE 'prometheus|KnnStats|SecurityException|AccessControl' || true)
    is "$p 오류 줄 수" "$(printf %s "$e" | grep -c . || true)" 0
    [ -z "$e" ] || echo "$e" | head -5
  done
  echo
  if [ $FAIL = 0 ]; then echo "모두 통과"; else echo "실패한 항목이 있다"; fi
  echo "직접 보기: curl -u 'admin:$PW' localhost:$P1/_prometheus/metrics | grep goods   /  Prometheus http://localhost:$PP"
  echo "지우기:   test/local-check/run.sh down"
  return $FAIL
}
knn_seen() { local p; for p in $P1 $P2; do os $p /_prometheus/metrics | grep -q "^opensearch_knn_index_cache_graph_count{.*index=\"$KNN\"" || return 1; done; }

case ${1:-all} in
  all) up; check ;;
  check) check ;;
  down) down ;;
  *) sed -n '2,5p' "$0"; exit 2 ;;
esac
