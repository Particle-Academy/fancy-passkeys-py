<?php

// Run the recorded ceremonies through the PHP package and compare the outcomes.
//
//   php scripts/verify_ceremonies.php <checkout of fancy-passkeys-php, installed> [recorded.json]
//
// Exits 1 when any outcome differs. The checkout is only read.

declare(strict_types=1);

require $argv[1] . '/vendor/autoload.php';

use FancyPasskeys\CeremonyType;
use FancyPasskeys\ChallengeRecord;
use FancyPasskeys\PasskeyException;
use FancyPasskeys\PasskeyPolicy;
use FancyPasskeys\PasskeyServer;
use FancyPasskeys\RelyingParty;
use FancyPasskeys\StoredCredential;
use FancyPasskeys\Support\InMemoryChallengeStore;
use FancyPasskeys\Support\InMemoryCredentialStore;

const FIELDS = [
    'id', 'publicKey', 'userHandle', 'signCount', 'transports', 'aaguid', 'backedUp', 'backupEligible',
    'uvInitialized', 'attestationFormat', 'createdAt', 'lastUsedAt', 'clonedAt',
];

$file = $argv[2] ?? __DIR__ . '/../tests/fixtures/ceremonies/recorded.json';
$cases = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR)['cases'];
$clock = static fn (): int => 1_800_000_000_000;
$different = 0;

foreach ($cases as $case) {
    $challenges = new InMemoryChallengeStore($clock);
    $credentials = new InMemoryCredentialStore();

    if ($case['stored'] !== null) {
        $credentials->save(new StoredCredential(...$case['stored']));
    }

    $type = CeremonyType::from($case['ceremony']);
    $challenges->put('state', new ChallengeRecord($case['challenge'], $type, $case['userHandle'], $clock() + 1000));
    $server = new PasskeyServer(
        new RelyingParty('example.com', 'Example App', ['https://example.com']),
        new PasskeyPolicy(...$case['policy']),
        $challenges,
        $credentials,
        $clock,
    );

    try {
        $type === CeremonyType::Registration
            ? $server->finishRegistration('state', $case['response'])
            : $server->finishAuthentication('state', $case['response']);
        $outcome = ['accepted' => true];
    } catch (PasskeyException $e) {
        $outcome = ['accepted' => false, 'error' => $e->toArray()['error']['code'], 'status' => $e->httpStatus()];
    }

    $after = $credentials->findById($case['response']['id']);
    $outcome['stored'] = $after === null ? null : array_intersect_key(get_object_vars($after), array_flip(FIELDS));

    // Same keys and values, in any order.
    if ($outcome != $case['expected'] || json_encode(sorted($outcome)) !== json_encode(sorted($case['expected']))) {
        $different++;
        printf("DIFFERENT  %s\n  expected %s\n  got      %s\n", $case['name'], json_encode($case['expected']), json_encode($outcome));
    }
}

printf("%d of %d ceremonies end the same in PHP\n", count($cases) - $different, count($cases));
exit($different > 0 || $cases === [] ? 1 : 0);

function sorted(array $value): array
{
    ksort($value);

    return array_map(static fn (mixed $item): mixed => is_array($item) && ! array_is_list($item) ? sorted($item) : $item, $value);
}
