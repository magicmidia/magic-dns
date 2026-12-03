<?php

declare(strict_types=1);

namespace Modules\Core\Support;

/**
 * "Report a problem" (docs/16 §8.1, 8-12): a pre-filled issue URL opened by the browser; the server never calls
 * the tracker. Works with GitHub/Gitea/Forgejo (`?title=&body=`) and GitLab (`?issue[title]=&issue[description]=`).
 */
final class IssueTracker
{
    public static function enabled(): bool
    {
        return (string) config('services.magicdns_issue_tracker.url') !== '';
    }

    public static function url(string $title, string $body): ?string
    {
        $base = (string) config('services.magicdns_issue_tracker.url');
        if ($base === '') {
            return null;
        }

        // Browsers and trackers cut very long URLs: the body is trimmed to stay well under 8 KB.
        $body = mb_strimwidth($body, 0, 6000, "\n…");
        $query = str_contains($base, 'gitlab')
            ? http_build_query(['issue' => ['title' => $title, 'description' => $body]], '', '&', PHP_QUERY_RFC3986)
            : http_build_query(['title' => $title, 'body' => $body], '', '&', PHP_QUERY_RFC3986);

        return $base.(str_contains($base, '?') ? '&' : '?').$query;
    }
}
