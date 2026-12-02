<?php

use Authxi\Laravel\Http\Controllers\AuthxiController;
use Illuminate\Support\Facades\Route;

Route::middleware(config('authxi.routes.middleware', ['web']))
    ->prefix(config('authxi.routes.prefix', 'auth'))
    ->name('authxi.')
    ->group(function () {
        Route::get('login', [AuthxiController::class, 'login'])->name('login');
        Route::get('callback', [AuthxiController::class, 'callback'])->name('callback');
        Route::match(['get', 'post'], 'logout', [AuthxiController::class, 'logout'])->name('logout');
    });
