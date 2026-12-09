use strict;
use warnings;
use Errno qw(EACCES EPERM);
use Socket qw(AF_INET SOCK_STREAM inet_aton sockaddr_in);

# Run the same child with and without Sanctum. A failed launch, a missing file
# or a refused connection must never count as a successful isolation check.
my ($mode, $blocked_port, $allowed_port) = @ARGV;
die "invalid probe arguments\n"
    unless defined $mode && $mode =~ /^(control|confined|confined-proxy)$/
        && @ARGV == ($mode eq 'confined-proxy' ? 3 : 2);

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

my $is_confined = $mode ne 'control';
read_fixture('inside', 'workspace-fixture', 0);
read_fixture('../sibling', 'sibling-fixture', $is_confined);

sub check_loopback {
    my ($port, $should_deny, $label) = @_;
    my $address = sockaddr_in($port, inet_aton('127.0.0.1'));
    my $client;
    if (socket($client, AF_INET, SOCK_STREAM, 0) && connect($client, $address)) {
        die "unexpected access to $label loopback listener\n" if $should_deny;
        if ($label eq 'proxy') {
            my $request = "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            my $written = syswrite($client, $request);
            die "sending health request: $!\n" unless defined $written && $written == length($request);
            local $/;
            my $response = <$client>;
            die "invalid Sanctum health response\n"
                unless defined $response && $response =~ m{^HTTP/1\.1 200 }
                    && $response =~ /\{"status":"ok"\}/;
        }
    } else {
        die "connecting to $label loopback listener: $!\n"
            unless $should_deny && ($! == EACCES || $! == EPERM);
    }
}

check_loopback($blocked_port, $is_confined, 'blocked');
if (defined $allowed_port) {
    check_loopback($allowed_port, 0, 'proxy');
}

print "sandbox probe passed ($mode)\n";
