<?php

declare(strict_types=1);

namespace Modules\Zones\Support\Epp;

use DOMDocument;
use DOMXPath;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * Generic EPP client (RFC 5730/5731) limited to what docs/16 C35 needs: login, DS replacement through the DNSSEC
 * extension (RFC 5910, `secDNS-1.1`: rem all + add) and logout.
 */
final readonly class EppClient
{
    private const string EPP = 'urn:ietf:params:xml:ns:epp-1.0';

    private const string DOMAIN = 'urn:ietf:params:xml:ns:domain-1.0';

    private const string SECDNS = 'urn:ietf:params:xml:ns:secDNS-1.1';

    public function __construct(private EppTransport $transport) {}

    /**
     * @throws EppException
     */
    public function login(string $username, #[SensitiveParameter] string $password): void
    {
        if (! str_contains($this->transport->greeting(), self::SECDNS)) {
            throw new EppException(__('The EPP server does not announce the DNSSEC extension (secDNS-1.1).'));
        }
        $this->command(sprintf(
            '<login><clID>%s</clID><pw>%s</pw><options><version>1.0</version><lang>en</lang></options>'
            .'<svcs><objURI>%s</objURI><svcExtension><extURI>%s</extURI></svcExtension></svcs></login>',
            self::xml($username), self::xml($password), self::DOMAIN, self::SECDNS,
        ));
    }

    /**
     * Replaces every DS of $domain with $ds (presentation `<zone> IN DS <tag> <alg> <digest type> <hex>` lines).
     *
     * @param  list<string>  $ds
     *
     * @throws EppException
     */
    public function replaceDs(string $domain, array $ds): void
    {
        $add = '';
        foreach ($ds as $line) {
            $f = preg_split('/\s+/', trim((string) preg_replace('/^.*\bDS\s+/i', '', $line))) ?: [];
            $add .= sprintf(
                '<secDNS:dsData><secDNS:keyTag>%d</secDNS:keyTag><secDNS:alg>%d</secDNS:alg><secDNS:digestType>%d</secDNS:digestType><secDNS:digest>%s</secDNS:digest></secDNS:dsData>',
                (int) ($f[0] ?? 0), (int) ($f[1] ?? 0), (int) ($f[2] ?? 0), self::xml(strtoupper(implode('', array_slice($f, 3)))),
            );
        }
        $this->command(
            sprintf('<update><domain:update xmlns:domain="%s"><domain:name>%s</domain:name></domain:update></update>', self::DOMAIN, self::xml(rtrim($domain, '.'))),
            sprintf('<secDNS:update xmlns:secDNS="%s"><secDNS:rem><secDNS:all>true</secDNS:all></secDNS:rem>%s</secDNS:update>', self::SECDNS, $add === '' ? '' : "<secDNS:add>{$add}</secDNS:add>"),
        );
    }

    public function logout(): void
    {
        try {
            $this->command('<logout/>');
        } catch (EppException) {
            // 1500 "ending session" is the normal answer; a failure here changes nothing already done.
        } finally {
            $this->transport->close();
        }
    }

    /**
     * @return string result message
     *
     * @throws EppException result code ≥ 2000
     */
    private function command(string $command, string $extension = ''): string
    {
        $trid = 'magicdns-'.Str::lower((string) Str::ulid());
        $xml = '<?xml version="1.0" encoding="UTF-8" standalone="no"?>'
            .sprintf('<epp xmlns="%s"><command>%s%s<clTRID>%s</clTRID></command></epp>', self::EPP, $command, $extension === '' ? '' : "<extension>{$extension}</extension>", $trid);

        $doc = new DOMDocument;
        if (@$doc->loadXML($this->transport->exchange($xml), LIBXML_NONET) === false) {
            throw new EppException(__('Malformed EPP response.'));
        }
        $xpath = new DOMXPath($doc);
        $xpath->registerNamespace('e', self::EPP);
        $code = (int) $xpath->evaluate('string(//e:response/e:result/@code)');
        $message = trim((string) $xpath->evaluate('string(//e:response/e:result/e:msg)'));
        if ($code < 1000 || $code >= 2000) {
            throw new EppException(__('EPP error :code: :message', ['code' => (string) $code, 'message' => $message]), $code);
        }

        return $message;
    }

    private static function xml(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }
}
