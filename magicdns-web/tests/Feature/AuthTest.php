<?php

declare(strict_types=1);

use App\Models\User;

it('renders the login page and has no public registration', function () {
    $this->get('/login')->assertOk();
    $this->get('/register')->assertNotFound();
});

it('logs in with valid credentials', function () {
    $user = User::factory()->create();

    $this->post('/login', ['email' => $user->email, 'password' => 'password'])->assertRedirect('/');
    $this->assertAuthenticatedAs($user);
});
