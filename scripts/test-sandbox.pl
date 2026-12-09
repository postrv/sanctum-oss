use strict;
use warnings;
use Errno qw(EACCES EPERM);
use Socket qw(AF_INET SOCK_STREAM inet_aton sockaddr_in);

# Run the same child with and without Sanctum. A failed launch, a missing file
# or a refused connection must never count as a successful isolation check.
my ($mode, $port) = @ARGV;
die "invalid probe arguments\n" unless @ARGV == 2 && $mode =~ /^(control|confined)$/;

sub read_fixture {
    my ($path, $expected, $should_deny) = @_;
    if (open my $file, '<', $path) {
        die "unexpected access to $path\n" if $should_deny;
        my $line = <$file>;
        die "incorrect contents in $path\n" unless defined $line && $line eq "$expected\n";
    } else {
        die "opening $path: $!\n" unless $should_deny && ($! == EACCES || $! == EPERM);
    }
}

read_fixture('inside', 'workspace-fixture', 0);
read_fixture('../sibling', 'sibling-fixture', $mode eq 'confined');

my $address = sockaddr_in($port, inet_aton('127.0.0.1'));
my $client;
if (socket($client, AF_INET, SOCK_STREAM, 0) && connect($client, $address)) {
    die "unexpected access to loopback listener\n" if $mode eq 'confined';
} else {
    die "connecting to loopback listener: $!\n"
        unless $mode eq 'confined' && ($! == EACCES || $! == EPERM);
}

print "sandbox probe passed ($mode)\n";
