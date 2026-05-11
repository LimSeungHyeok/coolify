<?php

use App\Models\Application;
use App\Models\Environment;
use App\Models\InstanceSettings;
use App\Models\PrivateKey;
use App\Models\Project;
use App\Models\Server;
use App\Models\StandaloneDocker;
use App\Models\Team;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Process\FakeProcessResult;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Storage;
use Visus\Cuid2\Cuid2;

uses(RefreshDatabase::class);

beforeEach(function () {
    InstanceSettings::unguarded(fn () => InstanceSettings::query()->create([
        'id' => 0,
        'is_api_enabled' => true,
    ]));
    Storage::fake('ssh-keys');
    config([
        'app.maintenance.driver' => 'file',
        'app.maintenance.store' => null,
        'constants.ssh.mux_enabled' => false,
    ]);

    $this->team = Team::factory()->create();
    $this->user = User::factory()->create();
    $this->team->members()->attach($this->user->id, ['role' => 'owner']);
    session(['currentTeam' => $this->team]);

    $this->token = $this->user->createToken('test-token', ['*']);
    $this->bearerToken = $this->token->plainTextToken;

    $privateKeyUuid = (string) new Cuid2;
    $this->privateKey = PrivateKey::withoutEvents(fn () => PrivateKey::unguarded(fn () => PrivateKey::create([
        'uuid' => $privateKeyUuid,
        'name' => 'Test Key',
        'private_key' => validApplicationLogsApiPrivateKey(),
        'team_id' => $this->team->id,
        'fingerprint' => 'test-application-logs-api-'.$privateKeyUuid,
    ])));
    Storage::disk('ssh-keys')->put("ssh_key@{$this->privateKey->uuid}", $this->privateKey->private_key);
    $keyLocation = $this->privateKey->getKeyLocation();
    if (! is_dir(dirname($keyLocation))) {
        mkdir(dirname($keyLocation), 0700, true);
    }
    file_put_contents($keyLocation, $this->privateKey->private_key);
    chmod($keyLocation, 0600);

    $this->server = Server::factory()->create([
        'team_id' => $this->team->id,
        'private_key_id' => $this->privateKey->id,
    ]);

    StandaloneDocker::withoutEvents(function () {
        $this->destination = $this->server->standaloneDockers()->firstOrCreate(
            ['network' => 'coolify'],
            ['uuid' => (string) new Cuid2, 'name' => 'test-docker']
        );
    });

    $this->project = Project::factory()->create(['team_id' => $this->team->id]);
    $this->environment = Environment::factory()->create(['project_id' => $this->project->id]);

    $this->application = Application::factory()->create([
        'environment_id' => $this->environment->id,
        'destination_id' => $this->destination->id,
        'destination_type' => $this->destination->getMorphClass(),
    ]);
});

afterEach(function () {
    if (isset($this->privateKey)) {
        @unlink($this->privateKey->getKeyLocation());
        @unlink($this->privateKey->getKeyLocation().'.lock');
    }
});

function validApplicationLogsApiPrivateKey(): string
{
    return '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBbhpqHhqv6aI67Mj9abM3DVbmcfYhZAhC7ca4d9UCevAAAAJi/QySHv0Mk
hwAAAAtzc2gtZWQyNTUxOQAAACBbhpqHhqv6aI67Mj9abM3DVbmcfYhZAhC7ca4d9UCevA
AAAECBQw4jg1WRT2IGHMncCiZhURCts2s24HoDS0thHnnRKVuGmoeGq/pojrsyP1pszcNV
uZx9iFkCELtxrh31QJ68AAAAEXNhaWxANzZmZjY2ZDJlMmRkAQIDBA==
-----END OPENSSH PRIVATE KEY-----';
}

function applicationLogsApiAuthHeaders(string $bearerToken): array
{
    return [
        'Authorization' => 'Bearer '.$bearerToken,
        'Content-Type' => 'application/json',
    ];
}

describe('GET /api/v1/applications/{uuid}/logs', function () {
    test('returns logs from the latest stopped container', function () {
        $containerId = 'stopped-container-id';
        $logs = "Booting app\nFatal: missing required env";

        Process::fake(function ($process) use ($containerId, $logs) {
            $command = (string) $process->command;

            if (str_contains($command, "docker ps -a --filter='label=coolify.applicationId={$this->application->id}'")) {
                return new FakeProcessResult(output: json_encode([
                    'ID' => $containerId,
                    'Names' => 'stopped-app-container',
                    'Labels' => "coolify.applicationId={$this->application->id}",
                    'State' => 'exited',
                    'Status' => 'Exited (1) 2 minutes ago',
                ]));
            }

            if (str_contains($command, "docker logs -n 50 {$containerId} 2>&1")) {
                return new FakeProcessResult(output: $logs);
            }

            if (str_contains($command, 'docker inspect')) {
                return new FakeProcessResult(output: json_encode([
                    'State' => ['Status' => 'exited'],
                ]));
            }

            throw new RuntimeException('Unexpected process command: '.$command);
        });

        $response = $this->withHeaders(applicationLogsApiAuthHeaders($this->bearerToken))
            ->getJson("/api/v1/applications/{$this->application->uuid}/logs?lines=50");

        $response
            ->assertOk()
            ->assertJson([
                'logs' => $logs,
            ]);

        Process::assertNotRan(fn ($process) => str_contains((string) $process->command, 'docker inspect'));
        Process::assertRan(fn ($process) => str_contains((string) $process->command, "docker logs -n 50 {$containerId} 2>&1"));
    });

    test('still returns bad request when no container is available', function () {
        Process::fake(function ($process) {
            $command = (string) $process->command;

            if (str_contains($command, "docker ps -a --filter='label=coolify.applicationId={$this->application->id}'")) {
                return new FakeProcessResult(output: '');
            }

            throw new RuntimeException('Unexpected process command: '.$command);
        });

        $response = $this->withHeaders(applicationLogsApiAuthHeaders($this->bearerToken))
            ->getJson("/api/v1/applications/{$this->application->uuid}/logs");

        $response
            ->assertStatus(400)
            ->assertJson([
                'message' => 'Application is not running.',
            ]);

        Process::assertNotRan(fn ($process) => str_contains((string) $process->command, 'docker logs'));
    });
});
