require 'minitest/autorun'
require 'tmpdir'
require 'digest'
require 'logger'
require 'shellwords'
require_relative '../esxi_vm'

class ESXiDeltaIntegrityTest < Minitest::Test
    class Remote
        attr_accessor :bytes, :corrupt, :changed, :powered_off
        attr_reader :copies

        def initialize
            @bytes = 'snapshot data'
            @copies = 0
            @powered_off = true
        end

        def delta_file_sha256(_path)
            Digest::SHA256.hexdigest(@bytes)
        end

        def file_size_bytes(_path)
            @bytes.bytesize
        end

        def pull_files(_source, target)
            @copies += 1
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

    def test_canonical_datastore_path_only
        assert ESXi::Client.verifiable_delta_path?('/vmfs/volumes/store/vm/disk.vmdk')
        ['/vmfs/volumes/store/../disk.vmdk', '/vmfs/volumes-other/store/disk',
         '/vmfs/volumes/store/$x.vmdk', '/vmfs/volumes/store/a b.vmdk'].each do |path|
            refute ESXi::Client.verifiable_delta_path?(path)
        end
    end
end
