<?php

namespace Authxi\Laravel\Tests\Unit;

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

/** The package stands on its own: no Socialite in its code or its dependencies. */
class DependenciesTest extends TestCase
{
    public function test_the_package_code_does_not_reference_socialite(): void
    {
        $root = dirname(__DIR__, 2);
        foreach (['src', 'config', 'routes', 'database'] as $dir) {
            $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/{$dir}", RecursiveDirectoryIterator::SKIP_DOTS));
            foreach ($files as $file) {
                $this->assertDoesNotMatchRegularExpression('/socialite/i', (string) file_get_contents($file->getPathname()), $file->getPathname());
            }
        }
    }

    public function test_composer_json_does_not_need_socialite(): void
    {
        $composer = json_decode((string) file_get_contents(dirname(__DIR__, 2).'/composer.json'), true);

        foreach (['require', 'require-dev', 'suggest'] as $section) {
            $this->assertArrayNotHasKey('laravel/socialite', $composer[$section] ?? [], $section);
        }
        $this->assertDoesNotMatchRegularExpression('/socialite/i', json_encode($composer));
    }
}
