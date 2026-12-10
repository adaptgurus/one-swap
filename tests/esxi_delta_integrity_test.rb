require 'minitest/autorun'
require 'logger'
require 'tmpdir'
require 'digest'
require_relative '../esxi_vm'

# The final VMware delta is applied only after each transferred file matches
# its ESXi-side SHA-256; a mismatch fails closed before any apply.
class DeltaIntegrityClient
    attr_reader :applied

    def initialize(transfer_dir, remote_digest)
        @transfer_dir = transfer_dir
        @remote_digest = remote_digest
        @applied = []
    end

    def pull_files(source, target)
        File.write(File.join(target, File.basename(source)), "delta-bytes:#{File.basename(source)}")
        true
    end

    def remote_sha256(_path)
        @remote_digest
    end

    def apply_vmdk_snapshot_to_raw(snapshot, parent)
        @applied << [snapshot, parent]
        true
    end
end

class ESXiDeltaIntegrityTest < Minitest::Test
    def run_commit(remote_digest_for)
        Dir.mktmpdir do |dir|
            transfer = File.join(dir, 'transfer')
            Dir.mkdir(transfer)
            state = {
                'transfer_dir' => transfer, 'convert_dir' => File.join(dir, 'convert'), 'results_dir' => File.join(dir, 'results'),
                'disks' => [{ 'active_snapshot_descriptor' => 'vm-000001.vmdk', 'active_snapshot_extent' => 'vm-000001-sesparse.vmdk',
                              'converted_raw_base_path' => File.join(dir, 'base.raw') }]
            }
            client = DeltaIntegrityClient.new(transfer, remote_digest_for.call)
            vm = ESXi::VirtualMachine.allocate
            vm.instance_variable_set(:@client, client)
            vm.instance_variable_set(:@name, 'web-01')
            vm.instance_variable_set(:@vm_storage, '/vmfs/volumes/ds1/web-01')
            vm.instance_variable_set(:@logger, Logger.new(nil))
            vm.define_singleton_method(:read_live2kvm_state) {|_d| state }
            vm.define_singleton_method(:write_live2kvm_state) {|_d, _s| true }
            vm.define_singleton_method(:graceful_shutdown) {|*_a| true }
            vm.define_singleton_method(:poweroff?) { true }
            vm.define_singleton_method(:live_storage_transfer_cleanup) {|*_a| nil }
            [vm.live2kvm_commit(dir), client.applied, state]
        end
    end

    def test_mismatched_remote_digest_applies_nothing
        result, applied, = run_commit(-> { '0' * 64 })
        assert_equal false, result
        assert_empty applied
    end

    def test_missing_remote_digest_applies_nothing
        result, applied, = run_commit(-> { nil })
        assert_equal false, result
        assert_empty applied
    end

    def test_matching_digest_applies_delta_and_records_manifest
        Dir.mktmpdir do |dir|
            transfer = File.join(dir, 'transfer')
            convert = File.join(dir, 'convert')
            Dir.mkdir(transfer)
            Dir.mkdir(convert)
            File.write(File.join(convert, 'disk0.raw'), 'raw')
            state = {
                'transfer_dir' => transfer, 'convert_dir' => convert, 'results_dir' => File.join(dir, 'results'),
                'disks' => [{ 'active_snapshot_descriptor' => 'vm-000001.vmdk', 'active_snapshot_extent' => 'vm-000001-sesparse.vmdk',
                              'converted_raw_base_path' => File.join(dir, 'base.raw') }]
            }
            # The fake writes "delta-bytes:<basename>"; serve the matching digest per file.
            client = DeltaIntegrityClient.new(transfer, nil)
            client.define_singleton_method(:remote_sha256) {|path| Digest::SHA256.hexdigest("delta-bytes:#{File.basename(path)}") }
            client.define_singleton_method(:os_morph) {|*_a| true }
            vm = ESXi::VirtualMachine.allocate
            vm.instance_variable_set(:@client, client)
            vm.instance_variable_set(:@name, 'web-01')
            vm.instance_variable_set(:@vm_storage, '/vmfs/volumes/ds1/web-01')
            vm.instance_variable_set(:@logger, Logger.new(nil))
            vm.define_singleton_method(:read_live2kvm_state) {|_d| state }
            vm.define_singleton_method(:write_live2kvm_state) {|_d, _s| true }
            vm.define_singleton_method(:write_live2kvm_metrics) {|_d, _m| true }
            vm.define_singleton_method(:graceful_shutdown) {|*_a| true }
            vm.define_singleton_method(:poweroff?) { true }
            vm.define_singleton_method(:cleanup_snapshot) {|_s| true }
            vm.define_singleton_method(:verify_vmx_base_disks) {|_s, _f| true }
            vm.define_singleton_method(:live2kvm_state_file) {|_d| File.join(transfer, 'oneswap-delta-state.yaml') }
            vm.define_singleton_method(:live_storage_transfer_cleanup) {|*_a| nil }
            result = vm.live2kvm_commit(dir)
            refute_equal false, result
            assert_equal 1, client.applied.length
            assert_equal 2, state['delta_manifest'].length
        end
    end
end

