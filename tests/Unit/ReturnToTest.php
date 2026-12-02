<?php

namespace Authxi\Laravel\Tests\Unit;

use Authxi\Laravel\ReturnTo;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ReturnToTest extends TestCase
{
    public static function safePaths(): array
    {
        return [
            ['/'],
            ['/billing'],
            ['/billing/invoices?tab=due'],
            ['/billing#pay'],
            ['/@user'],
            ['/search?q=https://example.com'],
        ];
    }

    public static function unsafeValues(): array
    {
        return [
            ['https://evil.com'],
            ['http://evil.com/billing'],
            ['//evil.com'],
            ['//evil.com/billing'],
            ['/\\evil.com'],
            ['\\\\evil.com'],
            ["/\t/evil.com"],
            ["/billing\n"],
            ['javascript:alert(1)'],
            ['billing'],
            [''],
            [null],
            [['/billing']],
            ['/'.str_repeat('a', 2048)],
        ];
    }

    #[DataProvider('safePaths')]
    public function test_accepts_paths_on_this_site(string $path): void
    {
        $this->assertSame($path, ReturnTo::safe($path));
    }

    #[DataProvider('unsafeValues')]
    public function test_refuses_anything_else(mixed $value): void
    {
        $this->assertNull(ReturnTo::safe($value));
    }

    public function test_intended_urls_become_paths_on_this_site_only(): void
    {
        $root = 'https://app.test';
        $this->assertSame('/billing?tab=due', ReturnTo::fromIntended('https://app.test/billing?tab=due', $root));
        $this->assertSame('/', ReturnTo::fromIntended('https://app.test', $root));
        $this->assertSame('/billing', ReturnTo::fromIntended('/billing', $root));
        $this->assertNull(ReturnTo::fromIntended('https://app.test.evil.com/billing', $root));
        $this->assertNull(ReturnTo::fromIntended('https://evil.com/billing', $root));
        $this->assertNull(ReturnTo::fromIntended('http://app.test/billing', $root));
        $this->assertNull(ReturnTo::fromIntended('https://app.test//evil.com', $root));
        $this->assertNull(ReturnTo::fromIntended('//evil.com', $root));
    }
}
