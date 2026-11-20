<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Validator;
use Modules\Core\Actions\SaveUserAction;
use Modules\Core\Data\UserData;
use Modules\Core\Enums\Role;

use function Laravel\Prompts\password;
use function Laravel\Prompts\select;
use function Laravel\Prompts\text;

/**
 * There is no public registration: the first administrator is created here.
 */
class CreateUserCommand extends Command
{
    protected $signature = 'magicdns:user:create {--name=} {--email=} {--password=} {--role=}';

    protected $description = 'Create a MagicDNS user with a role';

    public function handle(): int
    {
        $data = [
            'name' => $this->option('name') ?? text('Nome', required: true),
            'email' => $this->option('email') ?? text('E-mail', required: true),
            'password' => $this->option('password') ?? password('Senha', required: true),
            'role' => $this->option('role') ?? select('Papel', array_column(Role::cases(), 'value'), Role::Admin->value),
        ];

        $validator = Validator::make($data, [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'password' => ['required', 'string', 'min:12'],
            'role' => ['required', 'in:'.implode(',', array_column(Role::cases(), 'value'))],
        ]);

        if ($validator->fails()) {
            foreach ($validator->errors()->all() as $error) {
                $this->error($error);
            }

            return self::FAILURE;
        }

        $user = app(SaveUserAction::class)->handle(new UserData(
            name: $data['name'],
            email: $data['email'],
            role: Role::from($data['role']),
            password: $data['password'],
        ));

        $this->info("Usuário {$user->email} criado ({$data['role']}).");

        return self::SUCCESS;
    }
}
