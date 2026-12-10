require 'minitest/autorun'
require 'tmpdir'
require 'digest'
require 'logger'
require 'shellwords'
require 'json'
require_relative '../esxi_vm'

class ESXiDeltaIntegrityTest < Minitest::Test
    class Remote
        attr_accessor :bytes, :corrupt, :changed, :powered_off, :copy_ok
        attr_reader :copies

        def initialize
            @bytes = 'snapshot data'
            @copies = 0
            @powered_off = true
            @copy_ok = true
        end

        def delta_file_sha256(_path)
            Digest::SHA256.hexdigest(@bytes)
        end

        def file_size_bytes(_path)
            @bytes.bytesize
        end

        def pull_files(_source, target)
            @copies += 1
            return false unless @copy_ok
            path = Shellwords.split(target).fetch(0)
            File.binwrite(path, @corrupt ? 'bad data' : @bytes)
            @bytes = 'changed remotely' if @changed
            true
        end

        def vm_state(_id)
            @powered_off ? 'Powered off' : 'Powered on'
        end
    end

    def vm(remote)
        instance = ESXi::VirtualMachine.allocate
        instance.instance_variable_set(:@name, 'vm1')
        instance.instance_variable_set(:@id, 7)
        instance.instance_variable_set(:@vm_storage, '/vmfs/volumes/datastore/vm1')
        instance.instance_variable_set(:@vmx_file, '/vmfs/volumes/datastore/vm1/vm1.vmx')
        instance.instance_variable_set(:@vmx, {})
        instance.instance_variable_set(:@client, remote)
        instance.instance_variable_set(:@logger, Logger.new(nil))
        instance
    end

    def test_verified_snapshot_is_published_only_with_matching_digest
        Dir.mktmpdir do |dir|
            remote = Remote.new
            receipt = vm(remote).send(:verified_final_delta_file, 'disk.vmdk', dir)
            assert_equal Digest::SHA256.hexdigest(remote.bytes), receipt.fetch('sha256')
            assert_equal remote.bytes, File.binread(File.join(dir, 'disk.vmdk'))
        end
    end

    def test_corruption_or_remote_change_never_publishes_snapshot
        [:corrupt, :changed].each do |flag|
            Dir.mktmpdir do |dir|
                remote = Remote.new
                remote.public_send("#{flag}=", true)
                assert_nil vm(remote).send(:verified_final_delta_file, 'disk.vmdk', dir)
                refute File.exist?(File.join(dir, 'disk.vmdk'))
            end
        end
    end

    def test_running_source_never_copies_final_delta
        Dir.mktmpdir do |dir|
            remote = Remote.new
            remote.powered_off = false
            assert_nil vm(remote).send(:verified_final_delta_file, 'disk.vmdk', dir)
            assert_equal 0, remote.copies
        end
    end

    def test_ambiguous_apply_marker_prevents_prepare_and_cleanup
        Dir.mktmpdir do |dir|
            instance = vm(Remote.new)
            transfer = File.join(dir, 'esxi_client-vm1')
            Dir.mkdir(transfer)
            marker = File.join(transfer, 'oneswap-final-delta-apply.json')
            File.write(marker, 'partial')
            refute instance.live2kvm_prepare(dir)
            refute instance.live2kvm_cleanup(dir)
            assert_equal 'partial', File.read(marker)
        end
    end

    def test_failed_vmx_copy_does_not_reuse_stale_inventory
        remote = Remote.new
        instance = vm(remote)
        remote.bytes = %(scsi0:0.fileName = "disk-000001.vmdk"\n)
        assert_equal 'disk-000001.vmdk', instance.refresh_vmx['scsi0:0.fileName']
        remote.copy_ok = false
        assert_nil instance.refresh_vmx
        assert_empty instance.active_disks
    end

    def test_empty_disk_inventory_is_not_authoritative
        remote = Remote.new
        remote.bytes = %(displayName = "vm1"\n)
        assert_nil vm(remote).refresh_vmx
    end

    def test_prepared_checkpoint_replaces_previous_state
        Dir.mktmpdir do |dir|
            instance = vm(Remote.new)
            transfer = File.join(dir, 'esxi_client-vm1')
            Dir.mkdir(transfer, 0o700)
            assert instance.send(:write_live2kvm_state, dir, {'vm_id' => 7})
            assert instance.send(:write_live2kvm_state, dir, {'vm_id' => 7, 'delta' => 12})
            assert_equal({'vm_id' => 7, 'delta' => 12}, instance.live2kvm_state(dir))
        end
    end

    # PM-C3: a failed or unconfirmed graceful shutdown never reads the delta.
    def test_commit_never_pulls_when_shutdown_not_confirmed
        Dir.mktmpdir do |dir|
            remote = Remote.new
            remote.define_singleton_method(:delta_sha256_available?) { true }
            instance = vm(remote)
            transfer = File.join(dir, 'esxi_client-vm1')
            Dir.mkdir(transfer, 0o700)
            assert instance.send(:write_live2kvm_state, dir, {'transfer_dir' => transfer, 'disks' => []})
            instance.define_singleton_method(:prepared_delta_binding?) { |_d, _s| true }
            instance.define_singleton_method(:final_delta_file_plan) { |_s| ['disk-000001.vmdk'] }
            instance.define_singleton_method(:graceful_shutdown) { |*_a| false }
            refute instance.live2kvm_commit(dir)
            assert_equal 0, remote.copies
        end
    end

    # R2-C8: any apply marker phase blocks automatic re-run.
    def test_apply_marker_phases_block_rerun
        %w[APPLYING MORPHING PUBLISHED].each do |phase|
            Dir.mktmpdir do |dir|
                remote = Remote.new
                instance = vm(remote)
                transfer = File.join(dir, 'esxi_client-vm1')
                Dir.mkdir(transfer, 0o700)
                assert instance.send(:write_live2kvm_state, dir, {'transfer_dir' => transfer, 'disks' => []})
                File.write(File.join(transfer, 'oneswap-final-delta-apply.json'), JSON.generate({'phase' => phase}))
                instance.define_singleton_method(:prepared_delta_binding?) { |_d, _s| true }
                instance.define_singleton_method(:graceful_shutdown) { |*_a| raise 'must not shut down' }
                refute instance.live2kvm_commit(dir)
                assert_equal 0, remote.copies
            end
        end
    end

    def test_baseline_transfer_requires_matching_remote_digest
        Dir.mktmpdir do |dir|
            remote = Remote.new
            instance = vm(remote)
            instance.instance_variable_set(:@clone_dir, '/vmfs/volumes/datastore/vm1/vmkfstools_output')
            File.binwrite(File.join(dir, 'disk-flat.vmdk'), remote.bytes)
            manifest = instance.send(:verified_base_transfer, dir)
            assert_equal Digest::SHA256.hexdigest(remote.bytes), manifest.first.fetch('sha256')
            File.binwrite(File.join(dir, 'disk-flat.vmdk'), 'tampered!!!!!')
            assert_nil instance.send(:verified_base_transfer, dir)
        end
    end

    def test_snapshot_ownership_is_recorded_id_and_exact_description
        remote = Remote.new
        own = ESXi::Client.default_snapshot_options[:description]
        remote.define_singleton_method(:snapshots) do |_id|
            [{:id => '5', :name => 'OneSwap user', :description => 'user'},
             {:id => '9', :name => 'LayerSentry OneSwap x', :description => own}]
        end
        instance = vm(remote)
        assert_equal '9', instance.send(:owned_snapshot_id, 'LayerSentry OneSwap x')
        assert_nil instance.send(:owned_snapshot_id, 'OneSwap user')
        assert_equal :mismatch, instance.send(:recorded_owned_snapshot_id, {'snapshot_id' => '5', 'snapshot_name' => 'OneSwap user'})
        assert_equal '9', instance.send(:recorded_owned_snapshot_id, {'snapshot_id' => '9', 'snapshot_name' => 'LayerSentry OneSwap x'})
        refute instance.send(:oneswap_snapshot?, {:name => 'OneSwap anything', :description => 'user'})
    end

    def test_canonical_datastore_path_only
        assert ESXi::Client.verifiable_delta_path?('/vmfs/volumes/store/vm/disk.vmdk')
        ['/vmfs/volumes/store/../disk.vmdk', '/vmfs/volumes-other/store/disk',
         '/vmfs/volumes/store/$x.vmdk', '/vmfs/volumes/store/a b.vmdk'].each do |path|
            refute ESXi::Client.verifiable_delta_path?(path)
        end
    end
end
