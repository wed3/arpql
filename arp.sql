WITH
parameters AS MATERIALIZED (
    SELECT hex(:address) AS local_ip,
           hex(:mac) AS local_mac,
           hex(:target) AS target,
           hex(:packet) AS h,
           length(:packet) AS n
),
clean AS MATERIALIZED (
    SELECT
        coalesce((
            SELECT json_group_object(key,json(value))
            FROM json_each(:state,'$.cache')
            WHERE json_extract(value,'$.expires')>:now
        ),'{}') AS cache,
        coalesce((
            SELECT json_group_object(key,value)
            FROM json_each(:state,'$.pending')
            WHERE value>:now
        ),'{}') AS pending
),
parsed AS MATERIALIZED (
    SELECT
        substr(h,1,12) AS eth_dst,
        substr(h,13,12) AS eth_src,
        substr(h,41,4) AS opcode,
        substr(h,45,12) AS sha,
        substr(h,57,8) AS spa,
        substr(h,65,12) AS tha,
        substr(h,77,8) AS tpa
    FROM parameters
    WHERE :event='frame'
        AND typeof(:packet)='blob'
        AND n BETWEEN 42 AND 1514
        AND substr(h,25,16)='0806000108000604'
),
valid AS MATERIALIZED (
    SELECT parsed.*,
        CASE WHEN substr(spa,1,2) BETWEEN '01' AND 'DF'
                  AND substr(spa,1,2)!='7F'
                  AND spa!=local_ip
             THEN 1 ELSE 0 END AS sender_usable
    FROM parsed,parameters
    WHERE opcode IN ('0001','0002')
        AND eth_dst IN (local_mac,'FFFFFFFFFFFF')
        AND eth_src=sha
        AND sha NOT IN (local_mac,'000000000000')
        AND substr(sha,2,1) IN ('0','2','4','6','8','A','C','E')
),
decision AS MATERIALIZED (
    SELECT parameters.*,clean.*,valid.*,
        CASE
            WHEN :event='resolve'
                AND typeof(:target)='blob'
                AND length(:target)=4
                AND target!=local_ip
                AND substr(target,1,2) BETWEEN '01' AND 'DF'
                AND substr(target,1,2)!='7F'
            THEN CASE WHEN json_extract(cache,'$."'||target||'".mac') IS NOT NULL
                      THEN 'cache-hit' ELSE 'request' END
            WHEN opcode='0001'
                AND tpa=local_ip
                AND (sender_usable=1 OR spa='00000000')
            THEN 'reply'
            WHEN opcode='0002'
                AND eth_dst=local_mac
                AND tha=local_mac
                AND tpa=local_ip
                AND sender_usable=1
                AND json_extract(pending,'$."'||spa||'"') IS NOT NULL
            THEN 'learned'
            ELSE 'ignore'
        END AS action
    FROM parameters
    CROSS JOIN clean
    LEFT JOIN valid ON 1
),
updated AS (
    SELECT *,
        CASE WHEN action IN ('reply','learned') AND sender_usable=1
             THEN json_set(cache,'$."'||spa||'"',
                    json_object('mac',sha,'expires',:now+:cache_ttl))
             ELSE cache END AS new_cache,
        CASE WHEN action='request'
             THEN json_set(pending,'$."'||target||'"',:now+:pending_ttl)
             WHEN action IN ('reply','learned') AND sender_usable=1
             THEN json_remove(pending,'$."'||spa||'"')
             ELSE pending END AS new_pending
    FROM decision
)
SELECT action,
    json_object('cache',json(new_cache),'pending',json(new_pending)) AS state,
    CASE
        WHEN action='request' THEN
            'FFFFFFFFFFFF'||local_mac||'08060001080006040001'
            ||local_mac||local_ip||'000000000000'||target||hex(zeroblob(18))
        WHEN action='reply' THEN
            sha||local_mac||'08060001080006040002'
            ||local_mac||local_ip||sha||spa||hex(zeroblob(18))
    END AS frame,
    CASE WHEN action IN ('request','cache-hit') THEN target
         WHEN action IN ('reply','learned') THEN spa END AS peer_ip,
    CASE WHEN action='cache-hit' THEN json_extract(cache,'$."'||target||'".mac')
         WHEN action IN ('reply','learned') THEN sha END AS peer_mac
FROM updated;
