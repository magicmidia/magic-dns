<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Logs;

use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Modules\Telemetry\Support\Destinations;
use RuntimeException;

/**
 * Log export to a SIEM (docs/16 C38, also the Syslog/SIEM integration of C29): syslog over TLS (RFC 5425 octet
 * counting; `tcp://` / `udp://` addresses for collectors without TLS), HTTP JSON (POST of an array) or a file
 * (one line per event), each event formatted as JSON, CEF or RFC 5424.
 *
 * @phpstan-type Event array{stream: string, at: string, severity: int, action: string, message: string, fields: array<string, scalar|null>}
 */
final class LogExporter
{
    public const array DESTINATIONS = ['syslog_tls', 'http_json', 'file'];

    public const array FORMATS = ['json', 'cef', 'rfc5424'];

    public const array STREAMS = ['queries', 'audit', 'access'];

    private const array SEVERITY_NAMES = [0 => 'emergency', 1 => 'alert', 2 => 'critical', 3 => 'error', 4 => 'warning', 5 => 'notice', 6 => 'info', 7 => 'debug'];

    /** Syslog facility per stream: local0 (queries), log audit (audit), authpriv (access). */
    private const array FACILITIES = ['queries' => 16, 'audit' => 13, 'access' => 10];

    /**
     * @param  list<Event>  $events
     * @param  array{index?: string, api_key?: string}  $options  Elasticsearch
     *
     * @throws RuntimeException the destination refused or is unreachable (the caller keeps its cursor)
     */
    public static function send(string $destination, string $address, string $format, array $events, array $options = []): void
    {
        if ($events === []) {
            return;
        }
        $lines = array_map(fn (array $e): string => self::format($format, $e), $events);

        match ($destination) {
            'http_json' => Destinations::pin(Http::timeout(10)->acceptJson(), $address)->post($address, $format === 'json'
                ? array_map(self::jsonEvent(...), $events)
                : array_map(fn (string $line): array => ['format' => $format, 'message' => $line], $lines))->throw(),
            'file' => File::append($address, implode("\n", $lines)."\n"),
            'syslog_tls' => self::syslog($address, $lines),
            'elasticsearch' => self::elasticsearch($address, $options, $events),
            default => throw new RuntimeException("Unknown log destination {$destination}"),
        };
    }

    /**
     * @return Event
     */
    public static function testEvent(): array
    {
        return ['stream' => 'audit', 'at' => now()->toIso8601ZuluString('millisecond'), 'severity' => 5, 'action' => 'magicdns.test',
            'message' => 'MagicDNS test event', 'fields' => ['host' => gethostname() ?: 'magicdns']];
    }

    /**
     * @param  Event  $event
     */
    public static function format(string $format, array $event): string
    {
        return match ($format) {
            'cef' => self::cef($event),
            'rfc5424' => self::rfc5424($event),
            default => json_encode(self::jsonEvent($event), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
        };
    }

    /**
     * @param  Event  $event
     * @return array<string, scalar|null>
     */
    private static function jsonEvent(array $event): array
    {
        return ['@timestamp' => $event['at'], 'app' => 'magicdns', 'stream' => $event['stream'], 'severity' => self::SEVERITY_NAMES[$event['severity']] ?? 'info',
            'action' => $event['action'], 'message' => $event['message'], ...$event['fields']];
    }

    /**
     * ArcSight CEF:0; severity 0-10 from the syslog one.
     *
     * @param  Event  $event
     */
    private static function cef(array $event): string
    {
        $header = fn (string $v): string => str_replace(['\\', '|'], ['\\\\', '\\|'], $v);
        $value = fn (string $v): string => str_replace(['\\', '=', "\r", "\n"], ['\\\\', '\\=', '\\r', '\\n'], $v);
        $extension = ['rt' => (string) (strtotime($event['at']) * 1000), 'cat' => $event['stream'], 'msg' => $event['message']];
        foreach ($event['fields'] as $key => $v) {
            $extension['cs_'.preg_replace('/\W/', '_', (string) $key)] = (string) $v;
        }

        return sprintf('CEF:0|MagicDNS|Control Plane|%s|%s|%s|%d|%s',
            $header((string) config('app.version')), $header($event['action']), $header($event['message']),
            max(0, min(10, 10 - $event['severity'])),
            implode(' ', array_map(fn (string $k, string $v): string => $k.'='.$value($v), array_keys($extension), $extension)));
    }

    /**
     * @param  Event  $event
     */
    private static function rfc5424(array $event): string
    {
        $pri = (self::FACILITIES[$event['stream']] ?? 16) * 8 + $event['severity'];
        $param = fn (string $v): string => str_replace(['\\', '"', ']'], ['\\\\', '\\"', '\\]'], $v);
        $data = ['stream="'.$param($event['stream']).'"'];
        foreach ($event['fields'] as $key => $v) {
            $data[] = preg_replace('/[^A-Za-z0-9_.-]/', '_', (string) $key).'="'.$param((string) $v).'"';
        }
        $msgId = substr(preg_replace('/[^\x21-\x7e]/', '_', $event['action']) ?: '-', 0, 32);

        return sprintf('<%d>1 %s %s magicdns - %s [magicdns@32473 %s] %s', $pri, $event['at'], gethostname() ?: '-', $msgId, implode(' ', $data), $event['message']);
    }

    /**
     * Bulk API, one `index` action per event (docs/16 C29).
     *
     * @param  array{index?: string, api_key?: string}  $options
     * @param  list<Event>  $events
     */
    private static function elasticsearch(string $url, array $options, array $events): void
    {
        $body = '';
        foreach ($events as $event) {
            $body .= json_encode(['index' => ['_index' => $options['index'] ?? 'magicdns']])."\n".self::format('json', $event)."\n";
        }
        $http = Destinations::pin(Http::timeout(15)->connectTimeout(5)->acceptJson(), $url)->withBody($body, 'application/x-ndjson');
        if (($options['api_key'] ?? '') !== '') {
            $http = $http->withHeaders(['Authorization' => 'ApiKey '.$options['api_key']]);
        }
        $response = $http->post(rtrim($url, '/').'/_bulk')->throw();
        if ($response->json('errors') === true) {
            throw new RuntimeException('Elasticsearch rejected some documents');
        }
    }

    /**
     * @param  list<string>  $lines
     */
    private static function syslog(string $address, array $lines): void
    {
        $target = preg_match('#^(tls|tcp|udp)://#', $address) === 1 ? $address : 'tls://'.$address;
        $ssl = ['verify_peer' => true];
        // Internal destinations off: connect to the checked public IP; TLS still verifies the configured name.
        $ip = Destinations::publicIp($target);
        if ($ip !== null) {
            $ssl['peer_name'] = trim((string) parse_url($target, PHP_URL_HOST), '[]');
            $target = (string) preg_replace('#^(\w+://)(\[[^\]]+\]|[^:/]+)#', '${1}'.(str_contains($ip, ':') ? "[{$ip}]" : $ip), $target);
        }
        $socket = @stream_socket_client($target, $errno, $error, 5, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $ssl]));
        if ($socket === false) {
            throw new RuntimeException("Syslog {$target}: {$error}");
        }
        stream_set_timeout($socket, 5);
        $udp = str_starts_with($target, 'udp://');
        try {
            foreach ($lines as $line) {
                // RFC 5425/6587 octet counting on streams; one datagram per message on UDP.
                if (@fwrite($socket, $udp ? $line : strlen($line).' '.$line) === false) {
                    throw new RuntimeException("Syslog {$target}: write failed");
                }
            }
        } finally {
            fclose($socket);
        }
    }
}
