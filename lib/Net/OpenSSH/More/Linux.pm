package Net::OpenSSH::More::Linux;

#ABSTRACT: Useful methods for Linux machines

use 5.014;
use strict;
use warnings FATAL => 'all';
use re '/aaxs';
no autovivification;

use parent 'Net::OpenSSH::More';

use File::Slurper       ();
use IPC::System::Simple ();

=head1 NAME

Net::OpenSSH::More::Linux

=head1 DESCRIPTION

This module contains useful methods to complement the parent's when in use on
all Linux environments.

=head1 ASSUMPTIONS

This module assumes that both the local and remote machine are some variant of GNU/Linux.
Don't use this if that's not the case.

=cut

###################
# PRIVATE METHODS #
###################

my $get_addrs_for_iface = sub {
    my ( $self, $interface, $proto, $use_local ) = @_;
    $interface ||= $self->get_primary_adapter($use_local);
    $self->diag("Attempting to get $proto address for interface $interface");
    my $regex = $proto eq 'inet' ? '[\d\.]+' : '[\da-f:]+';    # Close enough

    my @cmd = ( 'ip', '-f', $proto, 'addr', 'show', $interface, qw{scope global dynamic} );

    # The list form, so that no shell sees the interface name.
    my $ip      = $use_local ? IPC::System::Simple::capturex( [ 0 .. 255 ], @cmd ) : ( $self->cmd(@cmd) )[0];
    my @matches = $ip =~ m/$proto\s+($regex)/g;
    return @matches;
};

#######################
# END PRIVATE METHODS #
#######################

=head1 METHODS

=head2 get_primary_adapter($use_local)

So, on Linux, there's no "primary" adapter, just the "correct" adapter
for whatever given route. As such, what's the best way to determine
this?

This is a method to guess the "best" device interface from /proc/net/route.
How does it determine this? By the "metric" stat -- the lower the better,
as the lower the cost, the higher the preference.
If you have set the metric improperly, you'll get bad results, but that's
nothing to do with the code here.

=over 4

=item use_local - Bool - optional: true for the local host instead of the remote host

=back

Returns Str, the name of the interface, or C<eth0> when no route names one.
Dies when the route table cannot be read.

    my $interface = $ssh->get_primary_adapter();

=cut

sub get_primary_adapter {
    my ( $self, $use_local ) = @_;
    my %interfaces;
    my $proc_route_path = $use_local ? File::Slurper::read_text('/proc/net/route') : $self->sftp->get_content('/proc/net/route');

    # One line of /proc/net/route, in pieces.  The columns are:
    # Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
    my $address = qr/[[:xdigit:]]{8}/;
    my $count   = qr/\d+/;
    my $columns = qr/\A (.+?) \s+ $address \s+ $address \s+ $count \s+ $count \s+ $count \s+ ($count) \s+/;
    my $tail    = qr/$address \s+ $count \s+ $count \s+ $count \s*\z/;

    foreach my $line ( split( /\n/, $proc_route_path ) ) {
        my ( $interface, $metric ) = $line =~ m/$columns $tail/;
        push @{ $interfaces{$metric} }, $interface if defined $metric && $interface;
    }
    my $lowest_metric = ( sort keys %interfaces )[0];
    my $interface;
    $interface = $interfaces{$lowest_metric}->[0] if defined $lowest_metric && $interfaces{$lowest_metric};
    return $interface || 'eth0';
}

=head2 get_remote_ips

Returns HASH of the IPv4 & IPv6 SLAAC addresses of an optionally provided interface.
If no interfaces is provided, use the default interface.

CAVEATS: This uses the C<ip> tool, so if your system is too old for this, perhaps consider
writing your own way to read the local IPs.

    my %ips = $ssh->get_remote_ips('eth0');

=cut

sub get_remote_ips {
    my ( $self, $interface ) = @_;
    return (
        'v4' => [ $get_addrs_for_iface->( $self, $interface, 'inet' ) ],
        'v6' => [ $get_addrs_for_iface->( $self, $interface, 'inet6' ) ],
    );
}

=head2 get_local_ips

Returns HASH of the IPv4 & IPv6 SLAAC addresses of an optionally provided interface.
If no interfaces is provided, use the default interface.
This one fetches it from the local machine and not the remote host, as sometimes
that can be useful (say in the context of a test where you need this info).
Same caveats that exist for get_remote_ips apply here.
Dies when C<ip> cannot be run.

    my %ips = $ssh->get_local_ips();

=cut

sub get_local_ips {
    my ( $self, $interface ) = @_;
    return (
        'v4' => [ $get_addrs_for_iface->( $self, $interface, 'inet',  1 ) ],
        'v6' => [ $get_addrs_for_iface->( $self, $interface, 'inet6', 1 ) ],
    );
}

=head2 copy($SOURCE, $DEST)

Effectively the same thing as `cp -a $SOURCE $DEST` on the remote server.

=over 4

=item SOURCE - Str - the path of the file to copy

=item DEST - Str - the path of the copy

=back

Returns a list of Str or Int, as C<cmd> does: STDOUT, STDERR and the exit code of C<cp>.

    $ssh->copy( '/etc/hosts', '/etc/hosts.orig' );

=cut

sub copy {
    my ( $self, $SOURCE, $DEST ) = @_;
    return $self->cmd( qw{cp -a}, $SOURCE, $DEST );
}

1;
